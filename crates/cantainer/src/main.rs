//! `cant`: run executables as least-privilege capsules. By default, you can't.
//!
//! There is no cantainerd. No daemon. You cant.

#![forbid(unsafe_code)]

mod apparmor;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod approve;
use cant_build as build;
mod canx;
mod catalog;
mod compose;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod discover;
#[cfg(unix)]
mod hardlinks;
mod install;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod lint;
#[cfg(any(target_os = "linux", test))]
mod nest;
mod netinfo;
mod netjoin;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod progress;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod publish;
mod scaffold;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod scan;
mod session;
mod sources;
mod supervise;
mod watch;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cant_launch::{LaunchError, POLICY_ENV, Plan};
use cant_policy::{Context, Origin, Policy, PolicyError, UserGrant, display_path};
use catalog::{Catalog, Found};
use clap::{CommandFactory, Parser, Subcommand};

/// Appends a line to a command's output. Commands write into a buffer that `main` prints, so a
/// closed pipe (`cant list | head`) ends `cant` quietly instead of panicking in `println`.
macro_rules! outln {
    ($out:expr) => {
        $out.push('\n')
    };
    ($out:expr, $($arg:tt)*) => {{
        use std::fmt::Write as _;
        let _ = writeln!($out, $($arg)*); // writing to a String can't fail
    }};
}

// After `outln!`, which they use.
mod factory;
mod import;

/// Exit status for refusals and errors of `cant` itself (as `env`, `nohup` and container
/// runtimes do), so they are distinguishable from the program's own exit status.
const EXIT_CANT: u8 = 125;
const EXIT_NOT_EXECUTABLE: u8 = 126;
const EXIT_NOT_FOUND: u8 = 127;

#[derive(Debug, Parser)]
#[command(
    name = "cant",
    version = install::own_version(),
    about = "Run executables as least-privilege capsules. By default, you can't.",
    after_help = "There is no cantainerd. No daemon. You cant."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Setup {
    /// Give this `cant` (if root owns it, e.g. /usr/local/bin/cant) the AppArmor profile
    /// Ubuntu requires before it can enforce network allow lists. The .deb does this for
    /// /usr/bin/cant
    Apparmor {
        /// Print the profile and where it would go, and change nothing
        #[arg(long)]
        print: bool,
        /// Unload and delete the profile
        #[arg(long, conflicts_with = "print")]
        remove: bool,
    },
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a cant: `cant run cat notes.txt`
    #[command(override_usage = "cant run [OPTIONS] <CANT> [ARGS]...")]
    Run(RunCommand),
    /// Run a published can: `cant x server-memory` (also installed as `canx`). Like `cant run`,
    /// but only for registry references and short names, and an allow list it can't enforce is
    /// refused
    #[command(override_usage = "cant x [OPTIONS] <REF> [ARGS]...")]
    X(XArgs),
    /// Run a cant as `cant run` would, traced (on macOS: from the sandbox's own reports), and
    /// compare what it did with what its label grants: what the sandbox refused (too tight?)
    /// and what the run never used (too loose?). A can's findings are stored as a report
    /// (`cant scan --list`). Linux on x86_64 or aarch64, and macOS
    #[command(override_usage = "cant lint [OPTIONS] <CANT> [ARGS]...")]
    Lint(RunCommand),
    /// Make a can from a cant: its program, the program's libraries (libc and the loader
    /// included), the manifest's `[pack]` files and an SBOM, as an OCI layout directory
    Pack {
        /// Cant name or path to a manifest
        cant: String,
        /// Where to write the can (default: ./NAME.can)
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    /// Build a can from a Canfile (docs/reference/canfile.md; experimental). `--explain` shows what it
    /// would build and the full label without building anything
    Build {
        /// The Canfile
        canfile: PathBuf,
        /// Resolve and download the sources and rewrite the Canfile's lock section
        #[arg(long, conflicts_with = "explain")]
        lock: bool,
        /// Show the can, its inputs, the lock's state and the label; build nothing
        #[arg(long)]
        explain: bool,
        /// Where to write the can (default: ./NAME.can)
        #[arg(short = 'o', long = "output", conflicts_with_all = ["lock", "explain"])]
        output: Option<PathBuf>,
        /// The platform to build for: on Linux, this machine's architecture (the default) or
        /// darwin/arm64 (macOS on Apple silicon) for a Canfile with [build.darwin]; on a Mac,
        /// darwin/arm64 only (the default)
        #[arg(long, value_name = "OS/ARCH", conflicts_with_all = ["lock", "explain"])]
        platform: Option<String>,
    },
    /// Import a package from its registry as a Canfile (docs/reference/import.md;
    /// experimental): `cant import npm://prettier@3.10.3`, `cant import pypi://yamllint`,
    /// `cant import github://cli/cli`. Plans and writes nothing by default; -o, --lock or
    /// --build write the draft Canfile, which grants nothing unless a reviewed override
    /// (--overrides) does. Exits 0 when ready, 1 when the plan needs review, 3 when it can't
    /// be imported
    Import {
        /// npm://NAME[@VERSION], pypi://NAME[==VERSION] or github://OWNER/REPO[@TAG]; a version
        /// or tag is exact or left out, for the latest one
        reference: String,
        /// Write the plan as JSON on stdout (the summary goes to stderr)
        #[arg(long)]
        json: bool,
        /// Write the draft to DIR/Canfile (default with --lock or --build: ./NAME)
        #[arg(short = 'o', long = "output", value_name = "DIR")]
        output: Option<PathBuf>,
        /// Write a draft that needs review, or replace an existing Canfile
        #[arg(long)]
        force: bool,
        /// Write the draft, then lock it as cant build --lock does
        #[arg(long, conflicts_with = "build")]
        lock: bool,
        /// Write the draft, lock it, and build it for this machine into DIR/NAME.can
        #[arg(long)]
        build: bool,
        /// The platforms the draft is for, separated by commas
        #[arg(long, value_name = "OS/ARCH,...", value_delimiter = ',', default_values_t = import::DEFAULT_TARGETS.iter().map(|t| t.to_string()).collect::<Vec<_>>())]
        targets: Vec<String>,
        /// A reviewed overrides file ([[override]] tables) that may give the draft its rights
        #[arg(long, value_name = "FILE")]
        overrides: Option<PathBuf>,
        /// Plan from a recorded fixture directory instead of the registry (offline)
        #[arg(long, value_name = "DIR", conflicts_with = "record")]
        replay: Option<PathBuf>,
        /// Record what the registry sent into a fixture directory, for --replay
        #[arg(long, value_name = "DIR")]
        record: Option<PathBuf>,
    },
    /// Merge builds of one can for different platforms (from `cant pack` or `cant build` for
    /// each) into one multi-platform can: `cant merge grep-amd64.can grep-arm64.can -o
    /// grep.can`. Every build must have the same name, version and manifest (apart from
    /// `[pack]`), so the can declares the same rights on every platform
    Merge {
        /// The cans to merge (layout directories), at least two
        #[arg(required = true, num_args = 2..)]
        cans: Vec<PathBuf>,
        /// Where to write the merged can
        #[arg(short = 'o', long = "output", required = true)]
        output: PathBuf,
    },
    /// Push a can (a directory made by `cant pack`) to a registry:
    /// `cant push grep.can ghcr.io/you/grep:3.11`. Credentials: CANT_REGISTRY_USER and
    /// CANT_REGISTRY_TOKEN
    Push {
        /// The can's directory
        can: PathBuf,
        /// Where to push it: HOST/NAME:TAG
        reference: String,
        /// Another tag in the same repository for the same can (repeatable): `--tag 2.4 --tag
        /// latest`. Written after the upload, one request each.
        #[arg(short, long = "tag", value_name = "TAG")]
        tags: Vec<String>,
        /// No progress output, only the result (and retries, errors)
        #[arg(short, long)]
        quiet: bool,
    },
    /// Download a can from a registry, check its signature and install it (`cant run REFERENCE`
    /// and `canx` do this on first use; pull to fetch ahead, or to update a tag)
    Pull {
        /// HOST/NAME:TAG, HOST/NAME@sha256:..., a short name (server-memory) or SOURCE/NAME
        reference: String,
        /// No progress output, only the result (and retries, errors)
        #[arg(short, long)]
        quiet: bool,
        /// Also download the sources its SBOM points to (each checked against its SHA-256),
        /// into ./NAME-VERSION-sources
        #[arg(long)]
        sources: bool,
    },
    /// Approve a can from a registry: what it may do, as its manifest says, for this repository
    /// and signer. `cant run` and `canx` ask on the terminal the first time; this approves
    /// beforehand, e.g. for an MCP client that starts the can without a terminal
    Approve {
        /// HOST/NAME:TAG, HOST/NAME@sha256:..., or a short name (server-memory)
        reference: String,
        /// Also approve a can older than the newest one approved (a downgrade)
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// Forget the approval for a can's repository: its next run asks again
    Revoke {
        /// HOST/NAME[:TAG], or a short name
        reference: String,
    },
    /// Remove cans and files the store no longer needs: cans no pin keeps that weren't used in
    /// 14 days (older versions after --refresh, local .can files), and leftovers of interrupted
    /// pulls. A pulled can stays until `cant rm`. On macOS also compiled sandbox profiles of
    /// other macOS versions or unused for 30 days
    Gc {
        /// List what would be removed, and remove nothing
        #[arg(long)]
        dry_run: bool,
        /// Don't wait 14 days: also remove unpinned cans used recently (a program still running
        /// from one keeps its open files, but may fail to load more), and on macOS every
        /// compiled profile
        #[arg(long)]
        now: bool,
    },
    /// Forget a pulled can: remove its pin, so the next `cant gc` removes its files. Its
    /// approval stays (`cant revoke` removes that)
    Rm {
        /// HOST/NAME[:TAG|@DIGEST], or a short name
        reference: String,
    },
    /// Show a cant's manifest, binary, digest and capabilities
    Inspect {
        /// Print one JSON object instead (docs/reference/inspect-json.md): the label, the pin,
        /// the signature, the SBOM summary and the newest report of each scanner
        #[arg(long)]
        json: bool,
        /// Cant name or path to a manifest
        cant: String,
    },
    /// Run a scanner on a can's files and keep its SARIF report with the can
    /// (docs/guides/scan-a-can.md). The scanner runs as a cant: it sees the can's files
    /// read-only, and otherwise only what its own manifest grants. Name it with a scanner
    /// definition (~/.config/cantainer/scanners/NAME.toml or /etc/cantainer/scanners/NAME.toml),
    /// or give it after `--` with `{root}` (the can's files), `{sbom}` (its SBOM) or `{out}`
    /// (a file to write the report to) in its arguments, the report on stdout otherwise
    #[command(override_usage = "cant scan [OPTIONS] <CAN> <SCANNER>\n       \
                          cant scan [OPTIONS] <CAN> -- <CANT> [ARGS]...\n       \
                          cant scan --list [--json] <CAN>")]
    Scan {
        /// List the reports stored for the can, newest first, with their files; download
        /// nothing
        #[arg(long, conflicts_with_all = ["approve_if_within", "offline", "ok_exit"])]
        list: bool,
        /// With --list: the reports' records as a JSON array, each with `record_file` and
        /// `sarif_file`
        #[arg(long, conflicts_with_all = ["scanner", "command", "approve_if_within", "offline", "ok_exit"])]
        json: bool,
        /// Print what to attest for the reports scanned here, as a JSON array of
        /// `{"record": …, "sarif": …}` (one `cosign attest --type
        /// https://cantainer.github.io/cantainer/spec/report/v1` predicate each); download
        /// nothing
        #[arg(long, conflicts_with_all = ["list", "json", "scanner", "command", "approve_if_within", "offline", "ok_exit"])]
        predicate: bool,
        /// For a scanner from a registry that isn't approved yet: run it without asking if
        /// everything it asks for is within the policy NAME (as `cant run --approve-if-within`)
        #[arg(long, value_name = "NAME", value_parser = policy_name)]
        approve_if_within: Option<String>,
        /// Never download: the can and the scanner must be in the store already
        #[arg(long)]
        offline: bool,
        /// With a scanner after `--`: an exit code that means the scan finished, findings or
        /// not (default 0). Repeatable
        #[arg(long = "ok-exit", value_name = "CODE", conflicts_with = "scanner")]
        ok_exit: Vec<i32>,
        /// The can: HOST/NAME:TAG, HOST/NAME@sha256:..., a short name such as server-memory,
        /// or a can directory (./x.can)
        can: String,
        /// The scanner definition's name
        #[arg(
            value_parser = scanner_name,
            required_unless_present_any = ["command", "list", "predicate"],
            conflicts_with_all = ["command", "list"]
        )]
        scanner: Option<String>,
        /// After `--`: the scanner (a cant or a can) and its arguments
        #[arg(last = true, value_name = "CANT", conflicts_with = "list")]
        command: Vec<String>,
    },
    /// Print a cant's manifest, e.g. to customize it:
    /// `cant show git > ~/.config/cantainer/cants/git.toml`
    Show {
        /// Cant name or path to a manifest
        cant: String,
    },
    /// List the cants that `cant run NAME` can find, and where each comes from
    List,
    /// Find cans in Can Hub's catalog (https://cantainer.github.io/cans/), best match first:
    /// every word must be in a can's name, keywords, upstream package, hosts or description;
    /// no words lists them all. What the catalog says about a can is a claim (`cant info
    /// --verify NAME` checks it). Exits 1 when nothing matches
    Search {
        /// Words to look for
        words: Vec<String>,
        /// Only cans of this category (mcp-server, ai-model, security, ...)
        #[arg(long)]
        category: Option<String>,
        /// Only cans that claim this network access
        #[arg(long, value_enum)]
        network: Option<Network>,
        /// Only cans built for this platform (linux/amd64, linux/arm64, darwin/arm64)
        #[arg(long, value_name = "OS/ARCH", conflicts_with = "here")]
        platform: Option<String>,
        /// Only cans built for this machine
        #[arg(long)]
        here: bool,
        /// Only this source's cans (cant source list; cantainer is Can Hub's)
        #[arg(long, value_name = "NAME")]
        source: Option<String>,
        #[command(flatten)]
        catalog: CatalogArgs,
    },
    /// Show what Can Hub's catalog says about a can, labelled as claims, and compare them with
    /// the can itself when it is in the store. Exits 1 when they differ
    Info {
        /// The can as `cant search` lists it: a short name (server-memory), SOURCE/NAME, or its
        /// full reference
        name: String,
        /// Pull the can (checking its signature, as `cant pull` does; nothing runs) and compare
        /// its label with the catalog's claims
        #[arg(long)]
        verify: bool,
        #[command(flatten)]
        catalog: CatalogArgs,
    },
    /// Catalogs besides Can Hub's, for cant search and cant info, and the names SOURCE/NAME
    /// they give cans. A source only helps find cans: running one still takes a trust rule in
    /// policy.toml, its signature and your approval
    Source {
        #[command(subcommand)]
        action: SourceAction,
    },
    /// Make or check a catalog of your own cans, for others to add with cant source add
    /// (docs/guides/publishing-cans.md)
    Catalog {
        #[command(subcommand)]
        action: CatalogAction,
    },
    /// Write a starting manifest for a program to ~/.config/cantainer/cants/, denying everything
    New {
        /// Program name (looked up in the system bin directories) or absolute path
        program: String,
        /// Overwrite an existing manifest, or shadow a built-in one
        #[arg(long)]
        force: bool,
    },
    /// List unresolved changes that cants made to files that run code outside the sandbox
    /// (`.git/hooks`, `.git/config`, `.envrc`, `.vscode`, ...); exits 1 if there are any
    Verify {
        /// Directory to check (default: the current directory)
        dir: Option<PathBuf>,
    },
    /// Show what a session changed: `cant diff 7f3a2c`
    Diff {
        /// Session ID (or its first digits), from `cant run`'s message or `cant log`
        session: String,
    },
    /// Put back the files a session changed, as they were before it
    Revert {
        /// Session ID (or its first digits)
        session: String,
        /// Overwrite files that changed again after the session
        #[arg(long)]
        force: bool,
    },
    /// Accept a session's changes, so `cant` stops reporting them
    Keep {
        /// Session ID (or its first digits)
        session: String,
    },
    /// List sessions in which cants changed files that run code outside the sandbox
    Log {
        /// Only sessions in this directory
        dir: Option<PathBuf>,
    },
    /// Check whether this kernel can sandbox cants
    Check {
        /// Instead: list the files under DIR that have other names (hard links), which a cant
        /// that may write DIR could change through it, and which of them cants get read-only
        /// (package trees such as node_modules, Linux). Exits 1 if any are reachable
        #[arg(long, value_name = "DIR")]
        hardlinks: Option<PathBuf>,
    },
    /// Put this cant on PATH: copy it to ~/.local/bin (or --dir), with canx next to it.
    /// For npm, PyPI and tarball installs; packages need no install step
    Install {
        /// The directory to install into (default: ~/.local/bin, or /usr/local/bin with
        /// --system)
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Install for every user (as root: `sudo ~/.local/bin/cant install --system`): into a
        /// directory only root can write, with the AppArmor profile Ubuntu needs before host
        /// allow lists can be enforced
        #[arg(long)]
        system: bool,
        /// Replace an older or a newer cant, or another program called cant or canx
        #[arg(long)]
        force: bool,
    },
    /// Set up what cant needs from the system (run with sudo)
    Setup {
        #[command(subcommand)]
        what: Setup,
    },
    /// Print a shell completion script: `cant completions bash > /etc/bash_completion.d/cant`
    Completions {
        /// bash, zsh, fish, elvish or powershell
        shell: clap_complete::Shell,
        /// The command to complete: cant, or canx (for packaging)
        #[arg(long, hide = true, default_value = "cant", value_parser = ["cant", "canx"])]
        command: String,
    },
    /// Run the network allow-list proxy as a plain HTTPS proxy, to check an allow list
    /// (experimental). Advisory only: without the network namespace a cant will get, a program
    /// can simply ignore it
    Proxy {
        /// Allowed hosts, comma-separated, as in `network = { allow = [...] }`:
        /// `api.github.com,*.example.com:8443`
        #[arg(long, required = true, value_delimiter = ',')]
        allow: Vec<String>,
        /// Loopback address to listen on (port 0: any free port)
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: std::net::SocketAddr,
        /// A proxy to chain through: http://[user:pass@]host:port or
        /// socks5h://[user:pass@]host[:port]
        #[arg(long)]
        upstream: Option<String>,
        /// Hosts to reach directly, not through --upstream (NO_PROXY syntax: names, .suffixes,
        /// IPs, CIDRs, optional :port; `*` for all)
        #[arg(long, requires = "upstream")]
        no_upstream: Option<String>,
    },
    /// Internal: try entering a user + network namespace and print `ok` or the failing step
    /// (run by `cant check` and `--explain` in a child, because it changes the process)
    #[command(hide = true, name = "__probe-netns")]
    ProbeNetns,
    /// Internal: try mounting a directory read-only in a user + mount namespace and print `ok`
    /// or the failing step (package trees of cants that write the project)
    #[command(hide = true, name = "__probe-readonly")]
    ProbeReadonly,
    /// Internal: the Can Factory's steps, run by cantainer/cans's factory.yml
    /// (design/CAN-FACTORY-OPS.md)
    #[command(hide = true)]
    Factory {
        #[command(subcommand)]
        action: factory::FactoryAction,
    },
    /// Write the man pages (cant.1, cant-run.1, ..., canx.1) into DIR, for packaging
    #[command(hide = true)]
    Man {
        /// Existing directory to write into
        dir: PathBuf,
    },
}

/// The options `cant run` and `canx` share.
#[derive(Debug, clap::Args)]
struct RunOptions {
    /// Print the effective policy and exit without running anything
    #[arg(long)]
    explain: bool,

    /// Also grant PATH (default access `r`; `rw`, `rx`, `rwx` also accepted). Needed to reach
    /// protected paths such as ~/.ssh. Repeatable.
    #[arg(long = "grant", value_name = "PATH[:ACCESS]")]
    grants: Vec<UserGrant>,

    /// For a cant with a network allow list: also allow HOST[:PORT] (port 443 by default). It
    /// may be a private host or an IP address (`10.0.0.5:6443`, `[fd00::1]:443`). Repeatable.
    #[arg(long = "allow-host", value_name = "HOST[:PORT]", value_parser = parse_allow_host)]
    allow_hosts: Vec<cant_manifest::net::UserHost>,

    /// Let the hosts you allow (with --allow-host, a URL argument or a variable such as
    /// GRAFANA_URL) be loopback or this machine's own addresses: services on this machine
    #[arg(long)]
    allow_loopback: bool,

    /// For a can from a registry that isn't approved yet: run it without asking if everything
    /// it asks for is within the policy NAME, refuse otherwise (for agents and CI; see
    /// docs/guides/using-cans.md). The policy is ~/.config/cantainer/approve/NAME.toml or
    /// /etc/cantainer/approve/NAME.toml, never a file named on the command line. Nothing is
    /// stored: each run checks again
    #[arg(long, value_name = "NAME", value_parser = policy_name)]
    approve_if_within: Option<String>,

    /// For a can from a registry: never download; run only what is in the store
    #[arg(long, conflicts_with = "refresh")]
    offline: bool,

    /// For a can from a registry named by tag: look the tag up again and pull what it names
    /// now (otherwise the digest pulled first is used). New rights are asked about again
    #[arg(long)]
    refresh: bool,

    /// Set by `cant lint` on the `cant run` it traces: stop until the tracer is attached, and
    /// log the network proxy's decisions to FILE
    #[arg(long, hide = true, value_name = "FILE")]
    lint_log: Option<PathBuf>,

    /// Set by `cant lint` on macOS on the `cant run` it reads Seatbelt's reports of: the tag
    /// they carry
    #[arg(long, hide = true, value_name = "TAG")]
    lint_tag: Option<String>,
}

/// Whether running a registry can may download it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fetch {
    /// Pull it if it isn't in the store.
    Missing,
    /// Look the tag up again (`--refresh`).
    Refresh,
    /// Never (`--offline`).
    Offline,
    /// Never: it must have been pulled already (`cant inspect`, a `cant` started by a
    /// supervisor or inside a cant, which can't write the store).
    Pulled,
}

#[derive(Debug, clap::Args)]
struct RunCommand {
    #[command(flatten)]
    opts: RunOptions,

    /// Cant name (looked up in ~/.config/cantainer/cants, /etc/cantainer/cants, then the
    /// built-in cants) or path to a manifest, then the program's arguments: files named there
    /// are granted as the manifest declares. Options after the name are the program's
    #[arg(
        value_name = "CANT",
        required = true,
        num_args = 1..,
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    command: Vec<OsString>,
}

/// What to run: `cant run`'s and `canx`'s arguments once read.
struct RunArgs {
    opts: RunOptions,
    cant: String,
    args: Vec<OsString>,
}

/// The first of `command` (the cant or can, which must be text and isn't an option) and the
/// rest (the program's arguments, as given).
fn split_command(command: Vec<OsString>) -> Result<(String, Vec<OsString>), Failure> {
    let mut it = command.into_iter();
    let first = it.next().unwrap_or_default();
    let first = first
        .into_string()
        .map_err(|f| Failure::new(format!("{} is not valid UTF-8", f.to_string_lossy())))?;
    if first.starts_with('-') {
        return Err(Failure::new(format!(
            "unknown option {first} (options go before the name; --help lists them)"
        )));
    }
    Ok((first, it.collect()))
}

/// `canx`'s arguments, also `cant x`'s.
#[derive(Debug, clap::Args)]
struct XArgs {
    #[command(flatten)]
    opts: RunOptions,

    /// Where the can's network allow list can't be enforced (no user namespaces), run it
    /// limited to the list's ports, to any host, instead of refusing; inside a cant whose list
    /// it can't narrow, run it with that cant's list
    #[arg(long)]
    allow_ports_only: bool,

    /// The can: HOST/NAME:TAG, HOST/NAME@sha256:..., or a short name such as server-memory
    /// (ghcr.io/cantainer/server-memory:latest), which must have been pulled (cant pull); then
    /// the program's arguments. Options after REF are the program's
    #[arg(
        value_name = "REF",
        required = true,
        num_args = 1..,
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    command: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
enum SourceAction {
    /// Add a catalog: it is fetched, and added only if its attestation was signed by
    /// --identity and it lists cans of one namespace outside ghcr.io/cantainer. Its cans are
    /// then named NAME/CAN
    Add {
        /// What to call it: 1 to 32 of a-z, 0-9 and - (acme)
        name: String,
        /// The catalog's https:// URL (its signature is at the same URL plus .sigstore.json)
        url: String,
        /// Who must have signed the catalog: a keyless identity, such as the publisher's
        /// workflow (https://github.com/acme/cans/.github/workflows/publish.yml@refs/heads/main)
        #[arg(long)]
        identity: String,
        /// The identity's OIDC issuer
        #[arg(long, default_value = sources::GITHUB_ISSUER)]
        issuer: String,
        /// The namespace its cans must be in (ghcr.io/acme); by default the catalog's own,
        /// recorded now and never changed by the catalog later
        #[arg(long, value_name = "REGISTRY/PATH")]
        namespace: Option<String>,
    },
    /// List the sources: Can Hub's (built in) and those added
    List {
        /// Print JSON instead
        #[arg(long)]
        json: bool,
    },
    /// Remove a source and its cached catalog (cans already pulled stay, by full reference)
    Remove {
        /// The source's name
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum CatalogAction {
    /// Write a catalog of the cans the Canfiles build: each is pulled from NAMESPACE at its
    /// Canfile's version, its signature checked against your trust policy, and what the
    /// catalog says about its rights, signer and digests is read from the can itself
    Build {
        /// The publisher's name, as people will see it (Acme)
        #[arg(long)]
        name: String,
        /// Where the cans are: REGISTRY/PATH (ghcr.io/acme)
        #[arg(long, value_name = "REGISTRY/PATH")]
        namespace: String,
        /// The publisher's https:// page
        #[arg(long)]
        url: Option<String>,
        /// Write it here instead of to stdout
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// The Canfiles (recipes/*/Canfile)
        #[arg(required = true, value_name = "CANFILE")]
        canfiles: Vec<PathBuf>,
    },
    /// Check a catalog as cant source add would (its signature, the format's rules), list cans
    /// named like Cantainer's, and with --pull compare each can's claims with the can.
    /// Exits 1 when anything is wrong
    Check {
        /// The catalog: an https:// URL, or a file with FILE.sigstore.json beside it
        catalog: String,
        /// Who must have signed it (a keyless identity)
        #[arg(long)]
        identity: String,
        /// The identity's OIDC issuer
        #[arg(long, default_value = sources::GITHUB_ISSUER)]
        issuer: String,
        /// The namespace it must list cans in; by default its own
        #[arg(long, value_name = "REGISTRY/PATH")]
        namespace: Option<String>,
        /// Pull every can (checking its signature against your trust policy; nothing runs)
        /// and compare its label, digest and signer with what the catalog says
        #[arg(long)]
        pull: bool,
    },
}

/// How `cant search` and `cant info` get the catalog.
#[derive(Debug, Clone, Copy, clap::Args)]
struct CatalogArgs {
    /// Print one JSON object instead (docs/reference/discovery-json.md): where the catalog
    /// came from, and the entries as it has them
    #[arg(long)]
    json: bool,
    /// Use only the copy of the catalog fetched before
    #[arg(long, conflicts_with = "refresh")]
    offline: bool,
    /// Fetch the catalog again, although the copy is less than an hour old
    #[arg(long)]
    refresh: bool,
}

/// `cant search --network`: what a can claims it may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Network {
    /// No network at all
    None,
    /// Only the hosts of an allow list
    Hosts,
    /// Any host
    Any,
}

/// `canx WORD ...` or `cant x WORD ...` for a reserved WORD: the command (`None` for anything
/// else, which runs a can).
fn reserved_command(args: &[OsString], canx: bool) -> Option<Result<Command, Failure>> {
    if canx {
        canx_command(args, "canx")
    } else if args.get(1).is_some_and(|a| a == "x") {
        canx_command(&args[1..], "cant x")
    } else {
        None
    }
}

/// `canx search|info|source ...` are `cant search|info|source`; the other reserved
/// words are refused, so they can become commands later (`canx -- NAME` runs a can of any name).
/// `args[0]` is the program (or `cant x`'s `x`), `spelling` how the user called it.
fn canx_command(args: &[OsString], spelling: &str) -> Option<Result<Command, Failure>> {
    let word = args.get(1)?.to_str()?;
    if !cant_registry_reserved(word) {
        return None;
    }
    Some(match word {
        "search" | "info" | "source" => {
            let mut argv: Vec<OsString> = vec!["canx".into()];
            argv.extend(args[1..].iter().cloned());
            Ok(Cli::parse_from(argv).command)
        }
        "help" => {
            let _ = CanxCli::command().print_help();
            std::process::exit(0);
        }
        other => Err(Failure::new(format!(
            "`{spelling} {other}` isn't a command yet, and no can may be named {other}; to run \
             a can of that name anyway: {spelling} -- {other}"
        ))),
    })
}

/// Whether `word` is one of the names reserved for `canx`'s commands
/// (`cant_registry::catalog::RESERVED`).
fn cant_registry_reserved(word: &str) -> bool {
    RESERVED.contains(&word)
}

/// The same list as `cant_registry::catalog::RESERVED`, which exists only where cans do; a
/// test checks they agree.
const RESERVED: &[&str] = &[
    "help", "info", "list", "run", "search", "source", "update", "x",
];

/// `canx`: the same binary started under that name.
#[derive(Debug, Parser)]
#[command(
    name = "canx",
    version = install::own_version(),
    override_usage = "canx [OPTIONS] <REF> [ARGS]...",
    about = "Run a published can. By default, you can't.",
    after_help = "canx REF is cant x REF. Everything canx says goes to stderr; stdin and \
                  stdout belong to the program."
)]
struct CanxCli {
    #[command(flatten)]
    x: XArgs,
}

/// A failure, already phrased for the user, with the exit status to use.
#[derive(Debug)]
struct Failure {
    message: String,
    code: u8,
}

impl Failure {
    fn new(message: impl Into<String>) -> Self {
        Failure {
            message: message.into(),
            code: EXIT_CANT,
        }
    }
}

impl From<PolicyError> for Failure {
    fn from(e: PolicyError) -> Self {
        Failure::new(e.to_string())
    }
}

impl From<LaunchError> for Failure {
    fn from(e: LaunchError) -> Self {
        let code = match &e {
            LaunchError::Exec { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                EXIT_NOT_FOUND
            }
            LaunchError::Exec { .. } => EXIT_NOT_EXECUTABLE,
            _ => EXIT_CANT,
        };
        Failure {
            message: e.to_string(),
            code,
        }
    }
}

fn main() -> ExitCode {
    // `cant lint`'s marker probe on macOS (lint::seatbelt): sandboxes itself, reads one file.
    #[cfg(target_os = "macos")]
    if let Some(marker) = std::env::var_os(lint::seatbelt::MARK_ENV) {
        return lint::seatbelt::mark(&marker);
    }
    let canx = std::env::args_os()
        .next()
        .is_some_and(|a| canx::invoked_as_canx(&a));
    let args: Vec<OsString> = std::env::args_os().collect();
    let command = match reserved_command(&args, canx) {
        Some(Ok(c)) => c,
        Some(Err(f)) => {
            eprintln!("{}: {}", if canx { "canx" } else { "cant" }, f.message);
            return ExitCode::from(f.code);
        }
        None if canx => Command::X(CanxCli::parse().x),
        None => Cli::parse().command,
    };
    let mut out = String::new();
    let result = match command {
        Command::Search {
            words,
            category,
            network,
            platform,
            here,
            source,
            catalog,
        } => {
            let platform = if here {
                let p = cant_pack::layout::this_platform();
                Some(format!("{}/{}", p.os, p.architecture))
            } else {
                platform
            };
            search_command(
                &words, category, network, platform, source, catalog, &mut out,
            )
        }
        Command::Info {
            name,
            verify,
            catalog,
        } => info_command(&name, verify, catalog, &mut out),
        Command::Source { action } => source_command(action, &mut out),
        Command::Catalog { action } => catalog_command(action, &mut out),
        Command::Run(c) => split_command(c.command).and_then(|(cant, args)| {
            let run_args = RunArgs {
                opts: c.opts,
                cant,
                args,
            };
            run(run_args, false, &mut out)
        }),
        Command::X(args) => x(args, &mut out),
        Command::Lint(c) => lint_command(c, &mut out),
        Command::Inspect { cant, json: false } => inspect(&cant, &mut out),
        Command::Inspect { cant, json: true } => inspect_json(&cant, &mut out),
        Command::Scan {
            list: true,
            json,
            can,
            ..
        } => scan_list(&can, json, &mut out),
        Command::Scan {
            predicate: true,
            can,
            ..
        } => scan_predicates(&can, &mut out),
        Command::Scan {
            approve_if_within,
            offline,
            ok_exit,
            can,
            scanner,
            command,
            ..
        } => {
            let how = ScanArgs {
                approve_if_within,
                offline,
                ok_exit,
                scanner,
                command,
            };
            scan_command(&can, how, &mut out)
        }
        Command::Approve {
            reference,
            allow_downgrade,
        } => approve_command(&reference, allow_downgrade, &mut out),
        Command::Revoke { reference } => revoke_command(&reference, &mut out),
        Command::Gc { dry_run, now } => gc_command(dry_run, now, &mut out),
        Command::Rm { reference } => rm_command(&reference, &mut out),
        Command::Pack { cant, output } => pack(&cant, output, &mut out),
        Command::Build {
            canfile,
            lock,
            explain,
            output,
            platform,
        } => build_can(
            &canfile,
            lock,
            explain,
            output,
            platform.as_deref(),
            &mut out,
        ),
        Command::Import {
            reference,
            json,
            output,
            force,
            lock,
            build,
            targets,
            overrides,
            replay,
            record,
        } => import::import_command(
            import::ImportArgs {
                reference,
                json,
                output,
                force,
                lock,
                build,
                targets,
                overrides,
                replay,
                record,
            },
            &mut out,
        ),
        Command::Merge { cans, output } => merge(&cans, &output, &mut out),
        Command::Push {
            can,
            reference,
            tags,
            quiet,
        } => push(&can, &reference, &tags, quiet, &mut out),
        Command::Pull {
            reference,
            quiet,
            sources,
        } => resolve_can(&reference).and_then(|r| pull(&r, quiet, sources, &mut out)),
        Command::Show { cant } => show(&cant, &mut out),
        Command::List => list(&mut out),
        Command::New { program, force } => new(&program, force, &mut out),
        Command::Verify { dir } => verify(dir, &mut out),
        Command::Diff { session } => with_session(&session, &mut out, session::describe),
        Command::Revert { session, force } => {
            with_session(&session, &mut out, |s| session::revert(s.clone(), force))
        }
        Command::Keep { session } => with_session(&session, &mut out, |s| session::keep(s.clone())),
        Command::Log { dir } => log(dir, &mut out),
        Command::Check { hardlinks: None } => Ok(check(&mut out)),
        Command::Check {
            hardlinks: Some(dir),
        } => check_hardlinks(&dir, &mut out),
        Command::Setup {
            what: Setup::Apparmor { print, remove },
        } => setup_apparmor(print, remove, &mut out),
        Command::Install { dir, system, force } => install_command(dir, system, force, &mut out),
        Command::Proxy {
            allow,
            listen,
            upstream,
            no_upstream,
        } => proxy(&allow, listen, upstream.as_deref(), no_upstream.as_deref()),
        Command::ProbeNetns => {
            outln!(
                out,
                "{}",
                cant_launch::netns::report(&cant_launch::netns::enter_with_listener().map(drop))
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::ProbeReadonly => {
            outln!(
                out,
                "{}",
                cant_launch::netns::report(&cant_launch::probe_readonly())
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Completions { shell, command } => generated(&mut out, |buf| {
            if command == "canx" {
                clap_complete::generate(shell, &mut CanxCli::command(), "canx", buf);
            } else {
                clap_complete::generate(shell, &mut Cli::command(), "cant", buf);
            }
            Ok(())
        }),
        Command::Factory { action } => {
            factory::factory_command(action, &mut out).map(|()| ExitCode::SUCCESS)
        }
        Command::Man { dir } => clap_mangen::generate_to(Cli::command(), &dir)
            .and_then(|()| clap_mangen::generate_to(CanxCli::command(), &dir))
            .map(|()| ExitCode::SUCCESS)
            .map_err(|e| Failure::new(format!("{}: {e}", dir.display()))),
    };
    if let Err(e) = write_stdout(&out) {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("cant: cannot write to standard output: {e}");
        }
        return ExitCode::from(EXIT_CANT);
    }
    match result {
        Ok(code) => code,
        Err(f) => {
            eprintln!("{}: {}", if canx { "canx" } else { "cant" }, f.message);
            ExitCode::from(f.code)
        }
    }
}

fn write_stdout(out: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(out.as_bytes())?;
    stdout.flush()
}

fn home_dir() -> Result<PathBuf, Failure> {
    match std::env::var_os("HOME") {
        Some(h) if Path::new(&h).is_absolute() => Ok(PathBuf::from(h)),
        _ => Err(Failure::new("HOME is not set to an absolute path")),
    }
}

fn context() -> Result<Context, Failure> {
    let home = home_dir()?;
    let home = std::fs::canonicalize(&home).unwrap_or(home);
    let cwd = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|e| Failure::new(format!("cannot determine the current directory: {e}")))?;
    Ok(Context::new(home, cwd))
}

fn locate(name: &str) -> Result<Found, Failure> {
    Catalog::standard(&home_dir()?)
        .find(name)
        .map_err(Failure::new)
}

fn parent_policy() -> Result<Option<Policy>, Failure> {
    match std::env::var(POLICY_ENV) {
        Ok(text) => Policy::from_toml(&text)
            .map(Some)
            .map_err(|e| LaunchError::ParentPolicy(e.to_string()).into()),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(LaunchError::ParentPolicy("not UTF-8".into()).into())
        }
    }
}

/// `$XDG_DATA_HOME/cantainer`, or `~/.local/share/cantainer`: the store and installed cans.
fn data_dir(home: &Path) -> PathBuf {
    cant_policy::Xdg::from_env(home).data.join("cantainer")
}

/// `name` as a can's layout directory (`./git.can`), if it is one.
fn can_layout(name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    ((name.contains('/') || name.ends_with(".can")) && path.join("oci-layout").is_file())
        .then(|| path.to_path_buf())
}

/// Installs (or finds) the can in a layout directory, or the pulled can for a registry
/// reference, and returns its manifest, root and how to start it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_can(
    name: &str,
    home: &Path,
    fetch: Fetch,
) -> Result<(Found, PathBuf, cant_launch::CanStart), Failure> {
    // Until the can is resolved and its use recorded, `cant gc` waits (cant_pack::gc). Dropped
    // when this returns, before the program starts.
    let _store_lock = cant_pack::gc::lock_store_shared(&data_dir(home));
    let can = if cant_registry::is_reference(name) {
        installed_or_pulled(name, home, fetch)?
    } else {
        cant_pack::install::install(Path::new(name), &data_dir(home))
            .map_err(|e| Failure::new(format!("{name} can't be used: {e}")))?
    };
    cant_pack::gc::touch_used(&can.dir);
    let text = std::fs::read_to_string(can.dir.join("config.toml"))
        .map_err(|e| Failure::new(format!("{}: {e}", can.dir.display())))?;
    let start = cant_launch::CanStart {
        root: can.root.clone(),
        loader: can
            .tree
            .entrypoint
            .loader
            .as_ref()
            .map(|l| can.root.join(l)),
        library_path: can
            .tree
            .entrypoint
            .library_path
            .iter()
            .map(|d| can.root.join(d))
            .collect(),
        userns: cant_launch::netns::predict_userns_here(),
    };
    let found = Found {
        source: catalog::Source::Can(PathBuf::from(name), can.digest.to_string()),
        text,
        manifest: can.manifest,
    };
    Ok((found, can.root, start))
}

/// The installed can for a registry reference: the one pulled before (the tag stays pinned
/// to the digest pulled first, no network involved), or pulled now when `fetch` allows it
/// (verified like `cant pull`, its report on stderr). A can whose recorded signature the trust
/// policy no longer accepts is pulled again, which checks it under the policy as it is.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn installed_or_pulled(
    name: &str,
    home: &Path,
    fetch: Fetch,
) -> Result<cant_pack::install::Installed, Failure> {
    let reference = cant_registry::parse(name).map_err(|e| Failure::new(e.to_string()))?;
    let policy = cant_registry::trust::Policy::load(home).map_err(Failure::new)?;
    let data = data_dir(home);
    let have = if fetch == Fetch::Refresh && reference.digest().is_none() {
        Ok(None)
    } else {
        cant_registry::installed(&data, &reference, &policy)
    };
    let why = match have {
        Ok(Some(can)) => return Ok(can),
        Ok(None) => "isn't in the store".to_string(),
        Err(e) => e.to_string(),
    };
    match fetch {
        Fetch::Missing | Fetch::Refresh => {}
        Fetch::Offline => {
            return Err(Failure::new(format!(
                "{name} can't be used offline: {why} (run it once without --offline)"
            )));
        }
        Fetch::Pulled => {
            return Err(Failure::new(format!(
                "{name} can't be used: {why}; pull it first: cant pull {name}"
            )));
        }
    }
    for line in fetch_can(name, home, false)? {
        eprintln!("cant: {line}");
    }
    cant_registry::installed(&data, &reference, &policy)
        .map_err(|e| Failure::new(format!("{name} can't be used: {e}")))?
        .ok_or_else(|| Failure::new(format!("{name} was pulled but isn't in the store")))
}

/// Pulls a can (verifying its signature) and says what happened, one line each.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fetch_can(reference: &str, home: &Path, quiet: bool) -> Result<Vec<String>, Failure> {
    pull_can(reference, home, quiet).map(|(lines, _)| lines)
}

/// Pulls a can: what to print, and the installed can.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pull_can(
    reference: &str,
    home: &Path,
    quiet: bool,
) -> Result<(Vec<String>, cant_pack::install::Installed), Failure> {
    let r = cant_registry::parse(reference).map_err(|e| Failure::new(e.to_string()))?;
    let data = data_dir(home);
    let policy = cant_registry::trust::Policy::load(home).map_err(Failure::new)?;
    let meter = progress::Meter::new(
        format!("pulling {reference}"),
        "downloading",
        "already here",
        quiet,
    );
    let result = cant_registry::pull(&r, &data, &cant_registry::credentials(), &policy, &|e| {
        meter.event(e)
    });
    let (state, took) = meter.finish();
    let pulled = result.map_err(|e| {
        // Resuming helps only once something was downloaded.
        let resumes = if state.moved_bytes > 0 {
            " (running it again resumes)"
        } else {
            ""
        };
        Failure::new(format!("can't pull {reference}: {e}{resumes}"))
    })?;
    let m = &pulled.can.manifest;
    let mut lines = vec![
        format!(
            "pulled {} {} from {reference} ({}): {} blobs downloaded, {} already here, {} \
             received in {}",
            m.name,
            m.version,
            pulled.digest,
            pulled.downloaded,
            pulled.reused,
            progress::size(state.moved_bytes),
            progress::duration(took)
        ),
        format!(
            "installed in {}",
            display_path(&data.join("cans").join(pulled.can.digest.hex()), home)
        ),
        format!("signature: {}", pulled.signature.summary()),
    ];
    // The reports attached to it by its signer, about this platform's build.
    let stored = scan::store_pulled(
        &pulled.can.dir,
        &pulled.can.digest.to_string(),
        &pulled.reports,
    );
    if stored.kept + stored.already > 0 {
        let signers: std::collections::BTreeSet<&str> =
            pulled.reports.iter().map(|r| r.signer.as_str()).collect();
        let signers: Vec<&str> = signers.into_iter().collect();
        let before = if stored.already > 0 {
            format!(", {} kept from before", stored.already)
        } else {
            String::new()
        };
        lines.push(format!(
            "reports: {} signed by {}{before} (cant inspect {reference})",
            stored.kept + stored.already,
            signers.join(", ")
        ));
    }
    for why in stored.problems.iter().chain(&pulled.skipped_reports) {
        lines.push(format!("report left out: {why}"));
    }
    if pulled.signature.signer.is_none() {
        lines.push(format!(
            "warning: this can is NOT signed; it runs with what its manifest declares. \
             Check it first: cant inspect {reference}"
        ));
    }
    Ok((lines, pulled.can))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_can(
    _name: &str,
    _home: &Path,
    _fetch: Fetch,
) -> Result<(Found, PathBuf, cant_launch::CanStart), Failure> {
    Err(Failure::new("cans run on Linux and macOS only"))
}

/// `--allow-host`'s value.
fn parse_allow_host(s: &str) -> Result<cant_manifest::net::UserHost, String> {
    cant_manifest::net::UserHost::parse(s)
}

/// Where administrators put approval policies for all users.
const SYSTEM_APPROVE_DIR: &str = "/etc/cantainer/approve";

/// Where administrators put scanner definitions for all users.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const SYSTEM_SCANNERS_DIR: &str = "/etc/cantainer/scanners";

/// `--approve-if-within NAME`: a policy name, never a path. A policy must be in a place no
/// cant can write (CANS.md §5); a path would let whoever writes the command line write the
/// policy too.
fn policy_name(s: &str) -> Result<String, String> {
    config_name(s, "approve", "policy")
}

/// `cant scan CAN NAME`: a scanner definition's name, never a path, for the same reason: a
/// definition decides what a scanner may see.
fn scanner_name(s: &str) -> Result<String, String> {
    config_name(s, "scanners", "scanner")
}

/// A name of a file in `~/.config/cantainer/DIR/` (letters, digits, `_` `.` `-`; no `.toml`),
/// or a hint naming where to put it.
fn config_name(s: &str, dir: &str, what: &str) -> Result<String, String> {
    let valid = |s: &str| {
        let mut chars = s.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            && !s.ends_with(".toml")
    };
    if valid(s) {
        return Ok(s.to_string());
    }
    let stem = Path::new(s)
        .file_stem()
        .and_then(|f| f.to_str())
        .filter(|f| valid(f))
        .unwrap_or("NAME");
    Err(format!(
        "takes a {what} name, not a file: put the {what} in \
         ~/.config/cantainer/{dir}/{stem}.toml and pass {stem}"
    ))
}

/// The file of the approval policy `name`: in `config` (the user's configuration directory,
/// a protected path) or else in `system`.
fn find_within(name: &str, config: &Path, system: &Path) -> Result<PathBuf, String> {
    find_named(name, "approve", "approval policy", config, system)
}

/// `config/cantainer/DIR/NAME.toml`, else `system/NAME.toml`.
fn find_named(
    name: &str,
    dir: &str,
    what: &str,
    config: &Path,
    system: &Path,
) -> Result<PathBuf, String> {
    let places = [
        config
            .join("cantainer")
            .join(dir)
            .join(format!("{name}.toml")),
        system.join(format!("{name}.toml")),
    ];
    if let Some(file) = places.iter().find(|f| f.exists()) {
        return Ok(file.clone());
    }
    Err(format!(
        "no {what} named {name} (looked for {} and {})",
        places[0].display(),
        places[1].display()
    ))
}

/// Hosts the user added on the command line: `--allow-host` entries and `--allow-loopback`.
type NetFlags<'a> = (&'a [cant_manifest::net::UserHost], bool);

fn prepare(
    name: &str,
    args: &[OsString],
    grants: &[UserGrant],
    (allow_hosts, allow_loopback): NetFlags<'_>,
    fetch: Fetch,
) -> Result<(Found, Context, Plan, Vec<cant_policy::Skipped>), Failure> {
    let mut ctx = context()?;
    ctx.allow_hosts = allow_hosts.to_vec();
    ctx.allow_loopback = allow_loopback;
    let (found, can_start) = if can_layout(name).is_some() || cant_registry::is_reference(name) {
        let (found, root, start) = open_can(name, &ctx.home, fetch)?;
        ctx = ctx.with_can(root);
        (found, Some(start))
    } else {
        (locate(name)?, None)
    };
    let mut built = cant_policy::build(&found.manifest, &ctx, args, grants)?;
    compose::include_cants(
        &found.manifest,
        &mut built,
        &ctx,
        &Catalog::standard(&home_dir()?),
    )
    .map_err(Failure::new)?;
    let skipped = built.skipped.clone();
    let parent = parent_policy()?;
    #[allow(unused_mut)]
    let mut plan = cant_launch::plan(
        &found.manifest,
        built,
        args,
        parent.as_ref(),
        &ctx.home,
        can_start.as_ref(),
    )?;
    #[cfg(target_os = "macos")]
    if parent.is_none() {
        plan.profile_cache = profile_cache_dir(&ctx.home, std::env::var_os(PROFILE_CACHE_ENV));
    }
    Ok((found, ctx, plan, skipped))
}

/// macOS: `0` turns the compiled-profile cache off (no reads, no writes).
#[cfg(target_os = "macos")]
const PROFILE_CACHE_ENV: &str = "CANT_PROFILE_CACHE";

/// macOS: where compiled Seatbelt profiles are kept (`<data>/cantainer/profiles`), unless
/// `setting` (`CANT_PROFILE_CACHE`) is `0`.
#[cfg(target_os = "macos")]
fn profile_cache_dir(home: &Path, setting: Option<OsString>) -> Option<PathBuf> {
    (setting.as_deref() != Some(std::ffi::OsStr::new("0")))
        .then(|| data_dir(home).join(PROFILES_DIR))
}

/// The compiled-profile cache's directory in the data directory (macOS).
#[cfg(target_os = "macos")]
const PROFILES_DIR: &str = "profiles";

/// Set by a supervisor for the `cant` it starts: `ok` when package trees can be mounted
/// read-only here (its probe passed), `no` otherwise.
const READONLY_ENV: &str = "CANT_READONLY";

/// Whether to mount the package trees read-only (failing closed if a mount then fails) or warn
/// that they stay writable. A supervisor's probe (`said`, [`READONLY_ENV`]) decides where it ran:
/// the allow-list child has its own user namespace, but mounts may still be refused there
/// (Docker's AppArmor profile, docker-default, with cant-seccomp.json). Otherwise the allow-list
/// child (`in_userns`) can mount, and anything else asks a probe child.
fn readonly_lock(
    said: Option<&std::ffi::OsStr>,
    in_userns: bool,
    probe: impl FnOnce() -> bool,
) -> bool {
    match said {
        Some(v) => v == "ok",
        None => in_userns || probe(),
    }
}

/// `canx REF` / `cant x REF`: the reference resolved, then `cant run`, refusing an allow list
/// it can't enforce unless `--allow-ports-only`.
fn x(args: XArgs, out: &mut String) -> Result<ExitCode, Failure> {
    let (reference, rest) = split_command(args.command)?;
    let reference = resolve_can(&reference)?;
    let run_args = RunArgs {
        opts: args.opts,
        cant: reference,
        args: rest,
    };
    run(run_args, !args.allow_ports_only, out)
}

/// A can's full reference from what the user typed: a reference, a short name, or
/// `SOURCE/NAME` through the user's sources (read only when the name could be one).
fn resolve_can(name: &str) -> Result<String, Failure> {
    let sources = if !cant_registry::is_reference(name) && name.contains('/') {
        sources::read(&cant_policy::Xdg::from_env(&home_dir()?).config).map_err(Failure::new)?
    } else {
        Vec::new()
    };
    canx::resolve(name, &sources).map_err(Failure::new)
}

/// `strict`: refuse an allow list whose hosts can't be enforced here, instead of running with
/// its ports only (`canx`).
fn run(args: RunArgs, strict: bool, out: &mut String) -> Result<ExitCode, Failure> {
    // Started by a `cant` that waits for it: end with it (Linux), even if it's SIGKILLed.
    supervise::die_with_parent()
        .map_err(|e| Failure::new(format!("{} can't run: {e}", args.cant)))?;
    // Started by a supervisor for an allowlisted cant: enter the network namespace first,
    // while this process has a single thread.
    let netns = std::env::var_os(netjoin::NETNS_ENV);
    let (proxy_port, nest_ports, endpoints) = match netns.as_deref() {
        Some(v) if v != netjoin::UNAVAILABLE => {
            let joined = netjoin::join(Path::new(v))
                .map_err(|e| Failure::new(format!("can't run behind the proxy: {e}")))?;
            (Some(joined.proxy_port), joined.nest_ports, joined.endpoints)
        }
        _ => (None, Vec::new(), Vec::new()),
    };
    // Linux: started again by a nested cant's supervisor, behind the proxy it runs on a port
    // the enclosing cant reserved (nest.rs).
    #[cfg(target_os = "linux")]
    let (netns, proxy_port, nest_ports) = match std::env::var_os(nest::SERVED_ENV) {
        Some(v) => {
            let (port, nest) = v
                .to_str()
                .and_then(cant_launch::parse_nest_ports)
                .ok_or_else(|| {
                    Failure::new(format!("{} isn't a list of ports", nest::SERVED_ENV))
                })?;
            (Some(v), Some(port), nest)
        }
        None => (netns, proxy_port, nest_ports),
    };
    // macOS: the supervisor's proxy already listens on this machine's loopback.
    #[cfg(target_os = "macos")]
    let (netns, proxy_port) = match std::env::var_os(netjoin::PROXY_PORT_ENV) {
        Some(v) => {
            let port = v
                .to_str()
                .and_then(|p| p.parse::<u16>().ok())
                .ok_or_else(|| Failure::new(format!("{} isn't a port", netjoin::PROXY_PORT_ENV)))?;
            (Some(v), Some(port))
        }
        None => (netns, proxy_port),
    };
    // Only the outermost `cant` downloads: the one a supervisor starts finds what its
    // supervisor pulled, and one inside a cant couldn't write the store.
    let nested = std::env::var_os(POLICY_ENV).is_some()
        || std::env::var_os(session::SUPERVISED_ENV).is_some()
        || netns.is_some();
    // Traced by `cant lint`: wait, stopped, until the tracer has attached.
    #[cfg(target_os = "linux")]
    if args.opts.lint_log.is_some() && !nested {
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::STOP)
            .map_err(|e| Failure::new(format!("can't wait to be traced: {e}")))?;
    }
    let fetch = if nested {
        Fetch::Pulled
    } else if args.opts.offline {
        Fetch::Offline
    } else if args.opts.refresh {
        Fetch::Refresh
    } else {
        Fetch::Missing
    };
    // Found before anything is pulled, so a misspelt name fails at once.
    let within = match &args.opts.approve_if_within {
        Some(name) => {
            let config = cant_policy::Xdg::from_env(&home_dir()?).config;
            Some(find_within(name, &config, Path::new(SYSTEM_APPROVE_DIR)).map_err(Failure::new)?)
        }
        None => None,
    };
    let (found, ctx, mut plan, skipped) = prepare(
        &args.cant,
        &args.args,
        &args.opts.grants,
        (&args.opts.allow_hosts, args.opts.allow_loopback),
        fetch,
    )?;
    let from_registry = can_layout(&args.cant).is_none() && cant_registry::is_reference(&args.cant);
    plan.lint_tag = args.opts.lint_tag.clone();
    // macOS: started again by a supervisor, which finds what this run leaves behind by it.
    plan.member = std::env::var_os(cant_launch::MEMBER_ENV).map(PathBuf::from);
    if args.opts.explain {
        print_explain(out, &found, &ctx, &plan, &skipped);
        if from_registry {
            print_signature(out, &args.cant, &ctx.home, &found.manifest);
        }
        return Ok(ExitCode::SUCCESS);
    }
    // The `cant` a supervisor started just runs the program; everything else happens in the
    // supervisor. Nested cants (inside another cant) don't supervise or remind either: the
    // outermost one covers them, and they couldn't write the session directory anyway.
    let supervised = std::env::var_os(session::SUPERVISED_ENV).is_some() || netns.is_some();
    let outermost = std::env::var_os(POLICY_ENV).is_none() && !supervised;
    if from_registry {
        // Checked by the supervisor and again by the `cant` it starts, which never asks.
        let within = within.as_deref();
        // Its directory in the store, where its reports are.
        let can = match &found.source {
            catalog::Source::Can(_, digest) => Some((
                data_dir(&ctx.home)
                    .join("cans")
                    .join(digest.trim_start_matches("sha256:")),
                digest.as_str(),
            )),
            _ => None,
        };
        let can = can.as_ref().map(|(dir, digest)| (dir.as_path(), *digest));
        require_approval(&args.cant, &found.manifest, &ctx, outermost, within, can)?;
    }
    if outermost {
        for line in session::reminder(&session::pending(&ctx.home, &ctx.cwd)) {
            eprintln!("cant: {line}");
        }
        let watched = watched(&plan.policy, &ctx.cwd);
        let allow = plan
            .effective
            .network
            .then(|| plan.effective.net_allow.clone())
            .flatten();
        if watched || allow.is_some() {
            let lint_log = args.opts.lint_log.as_deref();
            return run_supervised(&ctx, &plan, watched, allow, strict, lint_log);
        }
    }
    if !plan.readonly.is_empty() {
        plan.readonly_lock = readonly_lock(
            std::env::var_os(READONLY_ENV).as_deref(),
            proxy_port.is_some(),
            || matches!(netinfo::probe_readonly(), Some(Ok(()))),
        );
    }
    // Linux: a nested cant with an allow list (nest.rs) narrows it behind a proxy of its own,
    // or runs behind the enclosing proxy, or with its ports only; the last two are said, and
    // refused by `canx`.
    #[cfg(target_os = "linux")]
    if proxy_port.is_none() && netns.is_none() {
        let decided = nested_net(&plan.effective);
        if let Some(msg) = nest::warning(&plan.cant, &decided, &plan.effective) {
            if strict {
                return Err(Failure::new(nest::refusal(&msg)));
            }
            eprintln!("cant: {msg}");
        }
        match decided {
            nest::Nested::Same { upstream, deeper }
            | nest::Nested::Enclosing {
                upstream, deeper, ..
            } => plan.use_proxy_chain(upstream, deeper),
            nest::Nested::Narrow {
                upstream,
                own,
                deeper,
            } => return run_nested(&plan, upstream, own, deeper),
            nest::Nested::No | nest::Nested::PortsOnly { .. } => {}
        }
    }
    if let Some(port) = proxy_port {
        #[cfg(target_os = "linux")]
        {
            plan.use_proxy_chain(port, nest_ports);
            // TCP endpoints: each allowed name at an address of its own, in the cant's own
            // hosts file (this machine's other lines kept).
            let original = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
            let ports = endpoints.iter().map(|e| e.port).collect();
            plan.use_endpoints(ports, netjoin::hosts_file(&endpoints, &original));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (nest_ports, endpoints);
            plan.use_proxy(port);
        }
    }
    // macOS has no TCP endpoints yet: a host whose client connects without a proxy (named by
    // a database URL or a `{ host, port }` item) couldn't be reached, so the cant is refused.
    #[cfg(target_os = "macos")]
    if let Some(g) = plan.effective.net_user.iter().find(|g| g.direct) {
        return Err(Failure::new(format!(
            "{} can't reach {} on macOS: its client connects without a proxy (a database \
             driver), and TCP endpoints for such clients are Linux only for now",
            plan.cant, g.host
        )));
    }
    let mut warn = |msg: &str| eprintln!("cant: {msg}");
    Err(cant_launch::exec(plan, &mut warn).into())
}

/// Linux: what a nested cant's allow list gets here (nest.rs), from the enclosing cant's
/// policy and ports.
#[cfg(target_os = "linux")]
fn nested_net(effective: &Policy) -> nest::Nested {
    let parent = parent_policy().ok().flatten();
    let chain = std::env::var(cant_launch::NEST_PORTS_ENV)
        .ok()
        .and_then(|v| cant_launch::parse_nest_ports(&v));
    let tcp = parent.is_some() && cant_launch::landlock_tcp_rules();
    nest::decide(effective, parent.as_ref(), chain, tcp)
}

/// Linux: a nested cant whose allow list is narrower than its enclosing cant's. Its proxy
/// listens on `own` (reserved by the enclosing cant, so its Landlock rules allow it) and
/// chains through `upstream`; the `cant` started again runs the program behind it, allowed to
/// connect only there and to `deeper`. A port already taken is refused, never worked around.
#[cfg(target_os = "linux")]
fn run_nested(plan: &Plan, upstream: u16, own: u16, deeper: Vec<u16>) -> Result<ExitCode, Failure> {
    let cant = &plan.cant;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, own))
        .map_err(|e| Failure::new(format!("can't start {cant}'s proxy on port {own}: {e}")))?;
    let user = plan
        .effective
        .net_user
        .iter()
        .map(|g| g.host.clone())
        .collect();
    let allow = plan.effective.net_allow.clone().unwrap_or_default();
    netjoin::serve_chained(
        cant,
        listener,
        allow,
        user,
        plan.effective.net_loopback,
        upstream,
    )
    .map_err(|e| Failure::new(format!("can't start {cant}'s proxy: {e}")))?;
    let mut ports = own.to_string();
    for p in &deeper {
        ports.push(' ');
        ports.push_str(&p.to_string());
    }
    let outcome = supervise::run(None, vec![(nest::SERVED_ENV, ports.into())], None)
        .map_err(|e| Failure::new(format!("can't run {cant}: {e}")))?;
    Ok(supervise::exit_like(outcome.status))
}

/// Whether a cant may change files in the project directory that run code later: its
/// manifest (or a cant it may run) grants write access to the current directory, a parent of
/// it, or anything inside it. Files the user names on the command line, and `--grant`, don't
/// count: those are the user's own choice.
fn watched(policy: &Policy, cwd: &Path) -> bool {
    policy.grants.iter().any(|g| {
        g.access.write
            && matches!(g.origin, Origin::Manifest | Origin::Cant { .. })
            && (cwd.starts_with(&g.path) || g.path.starts_with(cwd))
    })
}

fn run_supervised(
    ctx: &Context,
    plan: &Plan,
    watched: bool,
    allow: Option<Vec<cant_manifest::net::HostPort>>,
    strict: bool,
    lint_log: Option<&Path>,
) -> Result<ExitCode, Failure> {
    let cant = &plan.cant;
    let session = if watched {
        Some(session::begin(&ctx.home, &ctx.cwd, cant).map_err(|e| {
            Failure::new(format!(
                "can't record what {cant} changes ({}: {e}); refusing to run it unwatched",
                session::root(&ctx.home).display()
            ))
        })?)
    } else {
        None
    };
    let (mut env, after) = match allow {
        Some(list) => network_setup(plan, list, strict, lint_log)?,
        None => (Vec::new(), None),
    };
    if !plan.readonly.is_empty() {
        let ok = matches!(netinfo::probe_readonly(), Some(Ok(())));
        env.push((READONLY_ENV, if ok { "ok" } else { "no" }.into()));
    }
    let outcome = supervise::run(session.as_ref().map(|(s, _)| s.id.as_str()), env, after);
    // Check even if starting the program failed: something may have run.
    if let Some((sess, before)) = session {
        match session::finish(sess, &before) {
            Ok(Some(message)) => eprintln!("cant: {message}"),
            Ok(None) => {}
            Err(e) => eprintln!("cant: couldn't check what {cant} changed: {e}"),
        }
    }
    let outcome = outcome.map_err(|e| Failure::new(format!("can't run {cant}: {e}")))?;
    if !outcome.killed.is_empty() {
        eprintln!(
            "cant: stopped what {cant} left running: {}",
            outcome.killed.join(", ")
        );
    }
    Ok(supervise::exit_like(outcome.status))
}

type NetSetup = (
    Vec<(&'static str, std::ffi::OsString)>,
    Option<supervise::AfterSpawn>,
);

/// For an allowlisted cant: where namespaces work, a socket for the `cant` started again to
/// join and a proxy to start once it runs; elsewhere the warning, and that `cant` runs with the
/// list's ports only, or (`strict`, for `canx`) a refusal.
#[cfg(not(target_os = "macos"))]
fn network_setup(
    plan: &Plan,
    allow: Vec<cant_manifest::net::HostPort>,
    strict: bool,
    lint_log: Option<&Path>,
) -> Result<NetSetup, Failure> {
    let probe = netinfo::probe();
    #[cfg(target_os = "linux")]
    if matches!(probe, Some(Ok(()))) {
        let user = plan
            .effective
            .net_user
            .iter()
            .map(|g| g.host.clone())
            .collect();
        let loopback = plan.effective.net_loopback;
        let mut sup = netjoin::Supervisor::new(&plan.cant, allow, user, loopback)
            .map_err(|e| Failure::new(format!("can't set up {}'s proxy: {e}", plan.cant)))?;
        if let Some(path) = lint_log {
            sup.log_to(path.to_path_buf());
        }
        let env = vec![(netjoin::NETNS_ENV, sup.path().as_os_str().to_owned())];
        let cant = plan.cant.clone();
        let after: supervise::AfterSpawn = Box::new(move |pid| {
            if let Err(e) = sup.serve(pid, std::time::Duration::from_secs(30)) {
                eprintln!("cant: {cant}'s proxy: {e}");
            }
        });
        return Ok((env, Some(after)));
    }
    let _ = (allow, lint_log); // the proxy runs only where namespaces work
    let mut warn = |why: &str| eprintln!("cant: {why}");
    ports_only(
        &plan.cant,
        &plan.effective,
        probe.as_ref(),
        strict,
        &mut warn,
    )
}

/// macOS: no namespace to make, so nothing to probe. The proxy listens on this machine's
/// loopback, and the cant's Seatbelt profile allows only its port: hosts are enforced on
/// every Mac. `canx`'s `strict` has nothing to refuse. `cant lint` gets the proxy's decisions
/// in `lint_log`, as on Linux.
#[cfg(target_os = "macos")]
fn network_setup(
    plan: &Plan,
    allow: Vec<cant_manifest::net::HostPort>,
    _strict: bool,
    lint_log: Option<&Path>,
) -> Result<NetSetup, Failure> {
    let user = plan
        .effective
        .net_user
        .iter()
        .map(|g| g.host.clone())
        .collect();
    let port = netjoin::start_proxy(
        &plan.cant,
        allow,
        user,
        plan.effective.net_loopback,
        lint_log.map(Path::to_path_buf),
    )
    .map_err(|e| Failure::new(format!("can't start {}'s proxy: {e}", plan.cant)))?;
    Ok((
        vec![(netjoin::PROXY_PORT_ENV, port.to_string().into())],
        None,
    ))
}

/// Where namespaces don't work: the cant runs with its allow list's ports only, after `warn`
/// says why its hosts can't be enforced; or (`strict`, for `canx`) it's refused.
#[cfg_attr(
    all(target_os = "macos", not(test)),
    expect(dead_code, reason = "hosts are enforced on every Mac")
)]
fn ports_only(
    cant: &str,
    effective: &cant_policy::Policy,
    probe: Option<&Result<(), cant_launch::netns::Failure>>,
    strict: bool,
    warn: &mut dyn FnMut(&str),
) -> Result<NetSetup, Failure> {
    let why = netinfo::not_enforced(cant, effective, probe, &cant_launch::netns::facts());
    if strict {
        return Err(Failure::new(netinfo::refused_ports_only(&why)));
    }
    warn(&why);
    Ok((
        vec![(netjoin::NETNS_ENV, netjoin::UNAVAILABLE.into())],
        None,
    ))
}

fn canonical_home() -> Result<PathBuf, Failure> {
    let home = home_dir()?;
    Ok(std::fs::canonicalize(&home).unwrap_or(home))
}

fn dir_or_cwd(dir: Option<PathBuf>) -> Result<PathBuf, Failure> {
    let dir = match dir {
        Some(d) => d,
        None => std::env::current_dir()
            .map_err(|e| Failure::new(format!("cannot determine the current directory: {e}")))?,
    };
    std::fs::canonicalize(&dir).map_err(|e| Failure::new(format!("{}: {e}", dir.display())))
}

fn verify(dir: Option<PathBuf>, out: &mut String) -> Result<ExitCode, Failure> {
    let home = canonical_home()?;
    let dir = dir_or_cwd(dir)?;
    let open = session::pending(&home, &dir);
    if open.is_empty() {
        outln!(out, "no unresolved changes in {}", dir.display());
        return Ok(ExitCode::SUCCESS);
    }
    for line in session::reminder(&open) {
        outln!(out, "{line}");
    }
    Ok(ExitCode::from(1))
}

fn with_session(
    id: &str,
    out: &mut String,
    action: impl FnOnce(&session::Session) -> Result<String, String>,
) -> Result<ExitCode, Failure> {
    let home = canonical_home()?;
    let s = session::find(&home, id).map_err(Failure::new)?;
    let text = action(&s).map_err(Failure::new)?;
    out.push_str(&text);
    if !text.ends_with('\n') {
        out.push('\n');
    }
    Ok(ExitCode::SUCCESS)
}

fn log(dir: Option<PathBuf>, out: &mut String) -> Result<ExitCode, Failure> {
    let home = canonical_home()?;
    let dir = dir.map(|d| dir_or_cwd(Some(d))).transpose()?;
    out.push_str(&session::log(&home, dir.as_deref()));
    Ok(ExitCode::SUCCESS)
}

fn origin_rank(o: &Origin) -> u8 {
    match o {
        Origin::Argument { .. } => 0,
        Origin::User => 1,
        Origin::Manifest => 2,
        Origin::ManifestExec => 3,
        Origin::Executable => 4,
        Origin::Library => 5,
        Origin::Can => 5,
        Origin::Cant { .. } => 6,
        Origin::Runtime => 7,
    }
}

fn yes_no(allowed: bool) -> &'static str {
    if allowed { "allowed" } else { "denied" }
}

fn print_policy(out: &mut String, ctx: &Context, policy: &Policy) {
    if policy.network && policy.net_allow.is_some() {
        // A nested cant stays in its enclosing cant's network (and its list).
        let nested = std::env::var_os(POLICY_ENV).is_some();
        // macOS: the profile allows only the proxy's port, on every Mac.
        #[cfg(target_os = "macos")]
        let (abi, hosts, limits) = (
            None,
            !nested,
            if nested {
                "the enclosing cant's sandbox applies (macOS can't add this cant's own)".to_string()
            } else {
                "enforced here (the Seatbelt profile allows only the filtering proxy's port)"
                    .to_string()
            },
        );
        // Linux: a nested cant's list (nest.rs).
        #[cfg(target_os = "linux")]
        if nested {
            let decided = nested_net(policy);
            let parent = parent_policy().ok().flatten();
            let abi = cant_launch::probe_kernel().landlock_abi;
            if let Some((network, limits)) = nest::explain(&decided, policy, parent.as_ref(), abi) {
                outln!(out, "network:      {network}");
                outln!(out, "host limits:  {limits}");
                return print_rest(out, ctx, policy);
            }
        }
        // Only for allow lists: these probes cost a little and say nothing otherwise.
        #[cfg(not(target_os = "macos"))]
        let (abi, hosts, limits) = {
            let probe = netinfo::probe();
            (
                cant_launch::probe_kernel().landlock_abi,
                matches!(probe, Some(Ok(()))) && !nested,
                netinfo::host_limits(probe.as_ref(), &cant_launch::netns::facts()),
            )
        };
        outln!(
            out,
            "network:      {}",
            netinfo::describe(policy, abi, hosts)
        );
        outln!(out, "host limits:  {limits}");
        if let Some(line) = netinfo::endpoints_line(policy).filter(|_| hosts) {
            outln!(out, "endpoints:    {line}");
        }
        if hosts {
            let (up, no, note) = netjoin::upstream_from(|n| std::env::var_os(n));
            if let Some(line) = netinfo::upstream_line(up.as_ref(), &no, note.as_deref()) {
                outln!(out, "upstream:     {line}");
            }
        }
    } else {
        outln!(
            out,
            "network:      {}",
            netinfo::describe(policy, None, false)
        );
    }
    print_rest(out, ctx, policy);
}

/// `--explain`'s policy after the network lines.
fn print_rest(out: &mut String, ctx: &Context, policy: &Policy) {
    outln!(out, "unix sockets: {}", yes_no(policy.unix_sockets));
    let env: Vec<String> = policy.env.iter().map(ToString::to_string).collect();
    outln!(
        out,
        "env:          {}",
        if env.is_empty() {
            "(none)".to_string()
        } else {
            env.join(", ")
        }
    );
    outln!(out, "files:");
    // The CPU facts (`cant_launch::cpu_facts`) are one line, not one per CPU.
    let cpu_fact = |g: &cant_policy::Grant| {
        g.origin == Origin::Runtime && g.path.starts_with(cant_launch::CPU_DIR)
    };
    let mut grants: Vec<_> = policy.grants.iter().filter(|g| !cpu_fact(g)).collect();
    grants.sort_by(|a, b| {
        origin_rank(&a.origin)
            .cmp(&origin_rank(&b.origin))
            .then(a.path.cmp(&b.path))
    });
    for g in grants {
        let note = if g.create { " (will be created)" } else { "" };
        outln!(
            out,
            "  {:<4} {:<48} {}{note}",
            g.access.to_string(),
            ctx.show(&g.path),
            g.origin
        );
    }
    if policy.grants.iter().any(cpu_fact) {
        outln!(
            out,
            "  {:<4} {:<48} runtime: CPU count and topology",
            "r",
            format!(
                "{}/{{{},cpu*/topology}}",
                cant_launch::CPU_DIR,
                cant_launch::CPU_FILES.join(",")
            )
        );
    }
    outln!(out, "  everything else: denied");
}

fn print_explain(
    out: &mut String,
    found: &Found,
    ctx: &Context,
    plan: &Plan,
    skipped: &[cant_policy::Skipped],
) {
    outln!(out, "cant:         {} ({})", plan.cant, found.source);
    let show = |args: &[std::ffi::OsString]| {
        std::iter::once(&plan.argv0)
            .chain(args.iter())
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    };
    match &plan.start {
        cant_launch::Start::Direct {
            loader,
            interp,
            program,
            args,
            ..
        } => {
            outln!(out, "program:      {}", program.display());
            outln!(out, "argv:         {}", show(args));
            outln!(
                out,
                "start:        the program itself, so /proc/self/exe is the program; in a \
                 private mount namespace the can's loader ({}) is its interpreter {}",
                loader.display(),
                interp.display()
            );
            outln!(
                out,
                "              where the namespace can't be set up: {} {}",
                plan.program.display(),
                show(&plan.args)
            );
        }
        cant_launch::Start::Planned => {
            outln!(out, "program:      {}", plan.program.display());
            outln!(out, "argv:         {}", show(&plan.args));
            if plan.program != plan.entrypoint {
                let why = if plan.nested {
                    "it runs inside another cant".to_string()
                } else if !plan.host_exec.is_empty() {
                    cant_launch::host_exec_reason(&plan.host_exec)
                } else {
                    cant_launch::netns::predict_userns_here()
                        .err()
                        .unwrap_or_else(|| "a user namespace can't be made here".into())
                };
                outln!(
                    out,
                    "start:        through the can's loader, so /proc/self/exe is the loader: {why}"
                );
            }
        }
    }
    for (name, value) in &found.manifest.env.set {
        outln!(out, "env set:      {name}={value}");
    }
    if plan.nested {
        outln!(
            out,
            "attenuation:  running inside another cant; showing the intersection"
        );
    }
    // Before print_policy: its Landlock probe restricts this process, and children of a
    // Landlock-restricted process can't mount.
    let readonly_ok =
        !plan.readonly.is_empty() && matches!(netinfo::probe_readonly(), Some(Ok(())));
    print_policy(out, ctx, &plan.effective);
    if !plan.readonly.is_empty() {
        let trees: Vec<String> = plan
            .readonly
            .iter()
            .map(|t| display_path(t, &ctx.home))
            .collect();
        let ok = readonly_ok;
        outln!(
            out,
            "read-only:    {}",
            if ok {
                format!(
                    "{} (package stores may be hardlinked there)",
                    trees.join(", ")
                )
            } else {
                format!(
                    "none: {} stay writable here (user namespaces don't work; see cant check)",
                    trees.join(", ")
                )
            }
        );
    }
    for s in skipped {
        outln!(
            out,
            "not found, not granted: {} ({})",
            display_path(&s.path, &ctx.home),
            s.origin
        );
    }
    if !plan.missing_libs.is_empty() {
        outln!(out, "libraries not found: {}", plan.missing_libs.join(", "));
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        // What macOS enforces: the Seatbelt profile, its parameters written in (standard
        // descriptors that are files or terminals are added when it runs).
        outln!(out, "seatbelt profile:");
        for line in cant_launch::seatbelt_profile(plan).lines() {
            outln!(out, "  {line}");
        }
        outln!(
            out,
            "compiled profile: {}",
            match cant_launch::compiled_profile_cached(plan) {
                Some(true) => "cached",
                Some(false) => "not cached yet",
                None if plan.nested => "the enclosing cant's sandbox applies",
                None => "cache off (CANT_PROFILE_CACHE=0)",
            }
        );
    }
}

fn inspect(name: &str, out: &mut String) -> Result<ExitCode, Failure> {
    let (found, ctx, plan, skipped) = prepare(name, &[], &[], (&[], false), Fetch::Pulled)?;
    let text = found.text.clone();
    let digest = cant_store::Digest::of_file(&plan.entrypoint)
        .map_err(|e| Failure::new(format!("{}: {e}", plan.entrypoint.display())))?;
    outln!(out, "manifest: {}", found.source);
    print_pin(out, name, &ctx.home);
    print_signature(out, name, &ctx.home, &found.manifest);
    print_contents(out, &found, &ctx.home);
    outln!(out, "---");
    out.push_str(&text);
    if !text.ends_with('\n') {
        outln!(out);
    }
    outln!(out, "---");
    outln!(out, "binary:       {}", plan.entrypoint.display());
    outln!(out, "digest:       {digest}");
    if plan.program != plan.entrypoint {
        outln!(
            out,
            "loader:       {} (the can's own)",
            plan.program.display()
        );
    }
    if let catalog::Source::Can(_, digest) = &found.source
        && let Some(preset) = can_preset(&ctx.home, digest)
    {
        print_preset(out, &preset);
    }
    outln!(out, "capabilities (without command-line files):");
    print_policy(out, &ctx, &plan.effective);
    for s in skipped {
        outln!(
            out,
            "not found, not granted: {} ({})",
            display_path(&s.path, &ctx.home),
            s.origin
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// `cant inspect --json`: the facts `cant inspect` prints, as one JSON object with
/// `"schema": 1` (docs/reference/inspect-json.md). What a catalog generator reads.
fn inspect_json(name: &str, out: &mut String) -> Result<ExitCode, Failure> {
    let (found, ctx, plan, _) = prepare(name, &[], &[], (&[], false), Fetch::Pulled)?;
    let digest = cant_store::Digest::of_file(&plan.entrypoint)
        .map_err(|e| Failure::new(format!("{}: {e}", plan.entrypoint.display())))?;
    let m = &found.manifest;
    let rights = cant_policy::Rights::of(m);
    let mut v = serde_json::json!({
        "schema": 1,
        "name": m.name,
        "version": m.version,
        "description": m.description,
        "source": source_json(&found.source),
        "entrypoint": { "path": plan.entrypoint, "digest": digest.to_string() },
        "rights": rights,
        "label": rights.lines(),
        // Which arguments are files or URLs it's given (the powerbox): not rights, so not in
        // the label, but what it may reach when you name something on its command line.
        "args": m.args,
    });
    if let catalog::Source::Can(_, can) = &found.source {
        can_json(&mut v, name, can, &ctx.home);
    }
    let text = serde_json::to_string_pretty(&v).map_err(|e| Failure::new(e.to_string()))?;
    outln!(out, "{text}");
    Ok(ExitCode::SUCCESS)
}

/// Where `cant inspect --json` found a cant: `{"kind": "file", "path": …}`, `{"kind":
/// "builtin"}` or `{"kind": "can", "digest": …}` (the installed can's manifest digest).
fn source_json(source: &catalog::Source) -> serde_json::Value {
    match source {
        catalog::Source::File(p) => serde_json::json!({ "kind": "file", "path": p }),
        catalog::Source::Builtin(_) => serde_json::json!({ "kind": "builtin" }),
        catalog::Source::Can(_, digest) => serde_json::json!({ "kind": "can", "digest": digest }),
    }
}

/// The facts only an installed can has: platform, pin and signature (a pulled can), preset,
/// SBOM summary, and the newest report of each scanner. Absent facts are `null`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn can_json(v: &mut serde_json::Value, name: &str, digest: &str, home: &Path) {
    let p = cant_pack::layout::this_platform();
    v["platform"] = serde_json::json!(format!("{}/{}", p.os, p.architecture));
    let reference = cant_registry::parse(name).ok();
    let data = data_dir(home);
    v["pin"] = reference
        .as_ref()
        .and_then(|r| cant_registry::pin(&data, r))
        .map_or(serde_json::Value::Null, |pin| {
            serde_json::json!({
                "reference": pin.reference,
                "index": pin.index,
                "manifest": pin.manifest.to_string(),
                "since": pin
                    .since
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
            })
        });
    v["signature"] = reference
        .as_ref()
        .and_then(|r| cant_registry::signature(&data, r).ok().flatten())
        .map_or(serde_json::Value::Null, |r| serde_json::json!(r));
    v["preset"] = serde_json::json!(can_preset(home, digest));
    let dir = data.join("cans").join(digest.trim_start_matches("sha256:"));
    v["sbom"] = cant_pack::sbom::Summary::read(&dir)
        .map_or(serde_json::Value::Null, |s| serde_json::json!(s));
    let (reports, _) = scan::stored(&dir, digest);
    let (latest, _) = scan::latest_per_label(&reports);
    v["reports"] = latest
        .iter()
        .map(|r| {
            serde_json::json!({
                "label": r.label,
                "tool": r.tool,
                "started": r.started,
                "summary": r.summary,
                "signer": r.signer,
            })
        })
        .collect();
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn can_json(_v: &mut serde_json::Value, _name: &str, _digest: &str, _home: &Path) {}

/// How a pulled can (a registry reference) was signed, as recorded when it was pulled, and
/// whether this version may run: what `cant run` would decide, without asking or recording.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn print_signature(out: &mut String, name: &str, home: &Path, manifest: &cant_manifest::Manifest) {
    use approve::Decision;
    let Ok(r) = cant_registry::parse(name) else {
        return;
    };
    let record = cant_registry::signature(&data_dir(home), &r).ok().flatten();
    if let Some(record) = &record {
        outln!(out, "signature: {}", record.summary());
        // The build that signed, as its verified certificate says it (keyless signatures).
        if let Some(build) = &record.build {
            outln!(out, "provenance: {}", build.describe());
        }
    }
    let stored =
        approve::path(&cant_policy::Xdg::from_env(home).config, &r).and_then(|f| approve::load(&f));
    let stored = match stored {
        Ok(stored) => stored,
        Err(e) => {
            outln!(out, "approval: {e}");
            return;
        }
    };
    let state = stored.as_ref().map_or_else(
        || "not approved yet".to_string(),
        |a| {
            format!(
                "{} by {}, {} version(s) approved",
                utc(a.approved_at),
                a.how,
                a.digests.len()
            )
        },
    );
    let Some(record) = record else {
        outln!(out, "approval: {state}");
        return;
    };
    let rights = cant_policy::Rights::of(manifest);
    let verdict = match approve::decide(stored.as_ref(), &record, &rights) {
        Decision::Run => "this version is approved".to_string(),
        Decision::Updated => "this version asks for nothing new: it runs".to_string(),
        Decision::Downgrade { .. } => format!(
            "this version is older than the newest approved (cant approve --allow-downgrade {name})"
        ),
        Decision::Ask {
            previous: Some(p), ..
        } => {
            format!("this version isn't from the signer you approved ({p}): cant approve {name}")
        }
        Decision::Ask {
            added: Some(added), ..
        } => format!(
            "this version also wants: {}; cant approve {name}",
            added
                .lines()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Decision::Ask { .. } => format!("cant approve {name}"),
    };
    outln!(out, "approval: {state}; {verdict}");
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn print_signature(_out: &mut String, _name: &str, _home: &Path, _m: &cant_manifest::Manifest) {}

/// The pin of a pulled can: the digest its tag stands for here, and since when.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn print_pin(out: &mut String, name: &str, home: &Path) {
    let Some(pin) = cant_registry::parse(name)
        .ok()
        .and_then(|r| cant_registry::pin(&data_dir(home), &r))
    else {
        return;
    };
    let since = pin
        .since
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| format!(" since {}", utc(d.as_secs() as i64)))
        .unwrap_or_default();
    outln!(
        out,
        "pinned:   {} (this machine: {}){since}; `cant run --refresh` looks again",
        pin.index,
        pin.manifest
    );
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn print_pin(_out: &mut String, _name: &str, _home: &Path) {}

/// What an installed can may do, in plain words (as the approval prompt says it), and what it
/// holds (from its tree and SBOM).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn print_contents(out: &mut String, found: &Found, home: &Path) {
    let catalog::Source::Can(name, digest) = &found.source else {
        return;
    };
    outln!(out, "it may:");
    for line in cant_policy::Rights::of(&found.manifest).lines() {
        outln!(out, "  {line}");
    }
    let dir = data_dir(home)
        .join("cans")
        .join(digest.trim_start_matches("sha256:"));
    let Ok(s) = cant_pack::sbom::Summary::read(&dir) else {
        print_reports(out, &dir, digest, &name.display().to_string());
        return;
    };
    let licensed = if s.packages > 0 {
        format!(" ({} with a known license)", s.licensed)
    } else {
        String::new()
    };
    outln!(
        out,
        "contents: {} files, {}; {} packages{licensed}",
        s.files,
        progress::size(s.bytes),
        s.packages
    );
    if let Some(line) = copyleft_line(&s.copyleft) {
        outln!(out, "{line}");
    }
    if let Some(built) = &s.built {
        let ago = days_since(built)
            .map(|d| format!(" ({d} days ago)"))
            .unwrap_or_default();
        outln!(out, "built:    {built}{ago}");
    }
    print_reports(out, &dir, digest, &name.display().to_string());
}

/// `cant inspect`'s reports section: the newest report of each scanner, then how many older
/// ones and unusable records there are (`cant scan --list` shows them all).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn print_reports(out: &mut String, dir: &Path, digest: &str, name: &str) {
    let (reports, bad) = scan::stored(dir, digest);
    if reports.is_empty() && bad.is_empty() {
        outln!(out, "reports:  none; run one with cant scan {name} SCANNER");
        return;
    }
    let (latest, older) = scan::latest_per_label(&reports);
    let mut prefix = "reports: ";
    for r in latest {
        let ago = days_since(&r.started)
            .map(|d| format!(", {d} days ago"))
            .unwrap_or_default();
        let missing = if r.sarif.is_none() {
            "; its report is missing"
        } else {
            ""
        };
        outln!(
            out,
            "{prefix} {}: {} ({}, {}{ago}; {}){missing}",
            r.label,
            r.summary.line(),
            r.tool,
            r.started.replacen('T', " ", 1).replace('Z', " UTC"),
            r.origin()
        );
        prefix = "         ";
    }
    let mut more = Vec::new();
    if older > 0 {
        more.push(format!("{older} older"));
    }
    if !bad.is_empty() {
        more.push(format!("{} unreadable", bad.len()));
    }
    if !more.is_empty() {
        outln!(out, "{prefix} {}: cant scan --list {name}", more.join(", "));
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn print_contents(_out: &mut String, _found: &Found, _home: &Path) {}

/// `cant inspect`'s line for a can's copyleft parts (from its SBOM), if it has any: their
/// licenses ask for the source to be available (CANS.md §8).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn copyleft_line(parts: &[String]) -> Option<String> {
    (!parts.is_empty()).then(|| {
        format!(
            "copyleft: {} (their licenses ask for the source to be available)",
            parts.join(", ")
        )
    })
}

/// Whole days from a `YYYY-MM-DD…` time to now, if it parses.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn days_since(time: &str) -> Option<i64> {
    let date = time.get(..10)?;
    let mut it = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let then = era * 146_097 + doe - 719_468;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64
        / 86_400;
    Some(now - then)
}

/// A time as `2026-12-06 11:50 UTC`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn utc(seconds: i64) -> String {
    cant_registry::signed::utc(seconds)
}

/// The signature record of an installed registry can. Opening the can checked it already, so
/// a missing one means the store changed under us.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn signature_record(
    name: &str,
    reference: &cant_registry::Reference,
    home: &Path,
) -> Result<cant_registry::signed::Record, Failure> {
    cant_registry::signature(&data_dir(home), reference)
        .map_err(|e| Failure::new(e.to_string()))?
        .ok_or_else(|| {
            Failure::new(format!(
                "{name} has no signature record; pull it again: cant pull {name}"
            ))
        })
}

/// A registry can runs only once approved (CANS.md §5). `may_ask`: ask on the terminal if
/// needed; otherwise (inside a cant, or the `cant` a supervisor started) only a stored approval
/// counts.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn require_approval(
    name: &str,
    manifest: &cant_manifest::Manifest,
    ctx: &Context,
    may_ask: bool,
    within: Option<&Path>,
    can: Option<(&Path, &str)>,
) -> Result<(), Failure> {
    use approve::Decision;
    let home = &ctx.home;
    let reference = cant_registry::parse(name).map_err(|e| Failure::new(e.to_string()))?;
    let record = signature_record(name, &reference, home)?;
    let rights = cant_policy::Rights::of(manifest);
    let file = approve::path(&cant_policy::Xdg::from_env(home).config, &reference)
        .map_err(Failure::new)?;
    let stored = approve::load(&file).map_err(Failure::new)?;
    let decision = approve::decide(stored.as_ref(), &record, &rights);
    match &decision {
        Decision::Run => return Ok(()),
        Decision::Updated => {
            if let Some(old) = stored {
                let (at, how) = (old.approved_at, old.how.clone());
                let mut new = approve::accept(Some(old), &record, &rights, &how, at);
                new.approved_at = at;
                // A `cant` inside another can't write the approvals (a protected path); the
                // update needs no approval, so it just runs.
                let _ = approve::save(&file, &new);
            }
            eprintln!(
                "cant: {name} is a new version ({}) that asks for nothing new",
                record.index
            );
            return Ok(());
        }
        Decision::Downgrade { approved, this } => {
            return Err(Failure::new(format!(
                "{name} is older than the newest version you approved (signed {}, approved one \
                 signed {}); to run it anyway: cant approve --allow-downgrade {name}",
                utc(*this),
                utc(*approved)
            )));
        }
        Decision::Ask { .. } => {}
    }
    if let Some(file) = within {
        let policy = approve::Within::load(file).map_err(Failure::new)?;
        let resolve = |p: &str| {
            cant_manifest::PathSpec::parse(p, true)
                .and_then(|spec| spec.resolve(home, &ctx.cwd, None))
                .map_or_else(|_| p.to_string(), |r| r.to_string_lossy().into_owned())
        };
        return policy
            .check(&record, &rights, &resolve, hosts_enforced(&rights))
            .and_then(|()| policy.check_reports(&can.map(report_facts).unwrap_or_default()))
            .map_err(|why| {
                let policy = file.file_stem().unwrap_or_default().to_string_lossy();
                Failure::new(format!(
                    "{name} {why} (not within policy {policy}, {})",
                    display_path(file, home)
                ))
            });
    }
    let hint = format!("approve it first: cant approve {name}");
    if !may_ask {
        return Err(Failure::new(format!(
            "{name} needs your approval, and a cant can't ask for it; {hint}"
        )));
    }
    let title = format!("{} {} ({name})", manifest.name, manifest.version);
    let question = approve::question(&title, &record, &rights, &decision);
    match approve::ask_terminal(&question) {
        None => Err(Failure::new(format!(
            "{name} needs your approval, and there's no terminal to ask on; {hint}"
        ))),
        Some(false) => Err(Failure::new(format!("{name} not approved"))),
        Some(true) => approve::save(
            &file,
            &approve::accept(stored, &record, &rights, "prompt", approve::now()),
        )
        .map_err(Failure::new),
    }
}

/// The can's stored reports (in `dir`, for its manifest digest), newest first, as an approval
/// policy judges them. A report with a signer was pulled with the can: only reports signed by
/// the can's own signer are kept (`scan::store_pulled`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn report_facts((dir, digest): (&Path, &str)) -> Vec<approve::ReportFacts> {
    scan::stored(dir, digest)
        .0
        .into_iter()
        .map(|r| approve::ReportFacts {
            age_days: days_since(&r.started),
            publisher: r.signer.is_some(),
            severities: r.summary.severities,
            levels: r.summary.levels,
            incomplete: r.summary.incomplete,
            scanner: r.label,
        })
        .collect()
}

/// Whether a can with these rights would have its allow list enforced (hosts, not just ports):
/// the network namespaces work here. Only asked when it has an allow list.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn hosts_enforced(rights: &cant_policy::Rights) -> bool {
    if !matches!(rights.network, cant_policy::Net::Hosts { .. }) {
        return true;
    }
    // The `cant` a supervisor started knows; otherwise ask a probe child.
    match std::env::var_os(netjoin::NETNS_ENV) {
        Some(v) => v != netjoin::UNAVAILABLE,
        None => matches!(netinfo::probe(), Some(Ok(()))),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn require_approval(
    _name: &str,
    _manifest: &cant_manifest::Manifest,
    _ctx: &Context,
    _may_ask: bool,
    _within: Option<&Path>,
    _can: Option<(&Path, &str)>,
) -> Result<(), Failure> {
    Err(Failure::new("cans run on Linux and macOS only"))
}

/// `cant approve REF`: approve a pulled can's rights for its repository and signer.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn approve_command(
    name: &str,
    allow_downgrade: bool,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    use approve::Decision;
    if std::env::var_os(POLICY_ENV).is_some() {
        return Err(Failure::new("cant approve doesn't run inside a cant"));
    }
    let name = resolve_can(name)?;
    let reference = cant_registry::parse(&name).map_err(|e| Failure::new(e.to_string()))?;
    let home = canonical_home()?;
    // Pulled if it isn't yet: what is approved is what was verified.
    let can = installed_or_pulled(&name, &home, Fetch::Missing)?;
    let record = signature_record(&name, &reference, &home)?;
    let rights = cant_policy::Rights::of(&can.manifest);
    let file = approve::path(&cant_policy::Xdg::from_env(&home).config, &reference)
        .map_err(Failure::new)?;
    let stored = approve::load(&file).map_err(Failure::new)?;
    let decision = approve::decide(stored.as_ref(), &record, &rights);
    let m = &can.manifest;
    match &decision {
        Decision::Run => {
            outln!(out, "{name} is already approved");
            return Ok(ExitCode::SUCCESS);
        }
        Decision::Downgrade { approved, this } if !allow_downgrade => {
            return Err(Failure::new(format!(
                "{name} is older than the newest version you approved (signed {}, approved one \
                 signed {}); to approve it anyway: cant approve --allow-downgrade {name}",
                utc(*this),
                utc(*approved)
            )));
        }
        Decision::Ask {
            previous: Some(p), ..
        } => eprintln!(
            "cant: warning: you approved this repository's cans as {p}; this one is {}",
            approve::signer_text(&record.signer, &record.issuer)
        ),
        _ => {}
    }
    approve::save(
        &file,
        &approve::accept(stored, &record, &rights, "cant approve", approve::now()),
    )
    .map_err(Failure::new)?;
    outln!(
        out,
        "approved {} {} ({name}), {}:",
        m.name,
        m.version,
        approve::signer_text(&record.signer, &record.issuer)
    );
    for line in rights.lines() {
        outln!(out, "  {line}");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn approve_command(
    _name: &str,
    _allow_downgrade: bool,
    _out: &mut String,
) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be approved on Linux and macOS only"))
}

/// `cant revoke REF`: forget the approval for a repository.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn revoke_command(name: &str, out: &mut String) -> Result<ExitCode, Failure> {
    let name = resolve_can(name)?;
    let reference = cant_registry::parse(&name).map_err(|e| Failure::new(e.to_string()))?;
    let home = canonical_home()?;
    let file = approve::path(&cant_policy::Xdg::from_env(&home).config, &reference)
        .map_err(Failure::new)?;
    let repository = format!(
        "{}/{}",
        reference.resolve_registry(),
        reference.repository()
    );
    if approve::revoke(&file).map_err(Failure::new)? {
        outln!(out, "revoked the approval for {repository}");
    } else {
        outln!(out, "{repository} wasn't approved");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn revoke_command(_name: &str, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be approved on Linux and macOS only"))
}

/// `cant gc`: see cant_pack::gc.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn gc_command(dry_run: bool, now: bool, out: &mut String) -> Result<ExitCode, Failure> {
    use cant_pack::gc;
    let home = canonical_home()?;
    let data = data_dir(&home);
    if !data.is_dir() {
        outln!(
            out,
            "cant gc: nothing to remove (no store at {})",
            display_path(&data, &home)
        );
        return Ok(ExitCode::SUCCESS);
    }
    let _lock = gc::lock_store(&data, gc::Mode::Exclusive, || {
        eprintln!("cant gc: waiting for a pull or a starting cant to finish");
    })
    .map_err(|e| Failure::new(format!("can't lock the store: {e}")))?;
    let opts = gc::Options {
        pinned: cant_registry::pins(&data)
            .iter()
            .map(|p| p.manifest)
            .collect(),
        grace: if now {
            std::time::Duration::ZERO
        } else {
            gc::GRACE
        },
        leftover_age: if now {
            std::time::Duration::ZERO
        } else {
            gc::LEFTOVER_AGE
        },
        dry_run,
        now: std::time::SystemTime::now(),
    };
    let report = gc::collect(&data, &opts)
        .map_err(|e| Failure::new(format!("cant gc removed nothing: {e}")))?;
    let verb = if dry_run { "would remove" } else { "removed" };
    let profiles = gc_profiles(&data, now, dry_run, verb)?;
    if let Some(line) = &profiles {
        outln!(out, "{line}");
    }
    for c in &report.cans {
        let short = &c.digest.hex()[..12];
        match &c.name {
            Some(n) => outln!(out, "{verb} can {n} ({short})"),
            None => outln!(out, "{verb} can {short}"),
        }
    }
    for l in &report.leftovers {
        outln!(out, "{verb} {}", display_path(l, &home));
    }
    if report.cans.is_empty() && report.leftovers.is_empty() && report.objects == 0 {
        if profiles.is_none() {
            outln!(out, "cant gc: nothing to remove");
        }
    } else {
        outln!(
            out,
            "cant gc: {verb} {} can(s), {} stored file(s), {} leftover(s): {} {}",
            report.cans.len(),
            report.objects,
            report.leftovers.len(),
            progress::size(report.bytes),
            if dry_run { "to free" } else { "freed" }
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// macOS: removes compiled profiles of other macOS builds, or unused for 30 days (`--now`:
/// all); the line saying so, if any were.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn gc_profiles(
    data: &Path,
    now: bool,
    dry_run: bool,
    verb: &str,
) -> Result<Option<String>, Failure> {
    use cant_launch::darwin::cache;
    let max_age = if now {
        std::time::Duration::ZERO
    } else {
        cache::MAX_UNUSED
    };
    let r = cache::collect(
        &data.join(PROFILES_DIR),
        cache::Key::build_here().as_deref(),
        std::time::SystemTime::now(),
        max_age,
        dry_run,
    )
    .map_err(|e| Failure::new(format!("cant gc: compiled profiles: {e}")))?;
    Ok((r.entries > 0).then(|| {
        format!(
            "cant gc: {verb} {} compiled profile(s): {}",
            r.entries,
            progress::size(r.bytes)
        )
    }))
}

/// Elsewhere there are no compiled profiles.
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn gc_profiles(
    _data: &Path,
    _now: bool,
    _dry_run: bool,
    _verb: &str,
) -> Result<Option<String>, Failure> {
    Ok(None)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn gc_command(_dry_run: bool, _now: bool, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans are stored on Linux and macOS only"))
}

/// `cant rm REF`: forgets the pin, so `cant gc` may remove the can.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rm_command(name: &str, out: &mut String) -> Result<ExitCode, Failure> {
    let name = resolve_can(name)?;
    let reference = cant_registry::parse(&name).map_err(|e| Failure::new(e.to_string()))?;
    let home = canonical_home()?;
    let data = data_dir(&home);
    let _lock = cant_pack::gc::lock_store_shared(&data);
    if !cant_registry::forget(&data, &reference).map_err(|e| Failure::new(e.to_string()))? {
        return Err(Failure::new(format!(
            "{name} isn't pulled, so there is nothing to remove"
        )));
    }
    outln!(
        out,
        "forgot {name}: `cant gc` removes its files once no other pin keeps them and it's \
         unused for 14 days (`cant gc --now`: at once). Its approval stays: cant revoke {name}"
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rm_command(_name: &str, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans are stored on Linux and macOS only"))
}

/// `cant scan`'s options, besides the can.
#[derive(Debug)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    expect(dead_code, reason = "cans run on Linux and macOS")
)]
struct ScanArgs {
    approve_if_within: Option<String>,
    offline: bool,
    ok_exit: Vec<i32>,
    scanner: Option<String>,
    command: Vec<String>,
}

/// The exit status of a scan that didn't produce a report.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const EXIT_SCAN_FAILED: u8 = 1;

/// A scan that failed: nothing is stored, and it never reads as clean.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scan_failed(why: impl std::fmt::Display) -> Failure {
    Failure {
        message: format!("the scan failed: {why}; nothing stored"),
        code: EXIT_SCAN_FAILED,
    }
}

/// The can `cant scan` scans: a can directory, a registry reference or a short name, opened as
/// `cant run` opens it (digest and signature checked, pulled if missing and allowed). A cant
/// that runs the system's files is refused: it has no fixed contents a report could be about.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scanned_can(
    name: &str,
    home: &Path,
    fetch: Fetch,
) -> Result<(String, cant_pack::install::Installed), Failure> {
    if can_layout(name).is_some() {
        let can = cant_pack::install::install(Path::new(name), &data_dir(home))
            .map_err(|e| Failure::new(format!("{name} can't be used: {e}")))?;
        return Ok((name.to_string(), can));
    }
    let not_a_can = || {
        Failure::new(format!(
            "{name} isn't a can: cant scan takes a published can (HOST/NAME:TAG, or a short \
             name such as server-memory) or a can directory; a cant that runs this system's \
             files has no fixed contents to scan"
        ))
    };
    let reference = if cant_registry::is_reference(name) {
        name.to_string()
    } else if Catalog::standard(home).find(name).is_ok() {
        return Err(not_a_can());
    } else {
        resolve_can(name).map_err(|_| not_a_can())?
    };
    let can = installed_or_pulled(&reference, home, fetch)?;
    Ok((reference, can))
}

/// What the record says about a program a scan ran: as given, its manifest's name and
/// version, its digest (a can's, or its program's), and how far its network reaches.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn tool_facts(run: &str, fetch: Fetch) -> Result<serde_json::Value, Failure> {
    let (found, _ctx, plan, _) = prepare(run, &[], &[], (&[], false), fetch)?;
    let digest = match &found.source {
        catalog::Source::Can(_, digest) => digest.clone(),
        _ => cant_store::Digest::of_file(&plan.entrypoint)
            .map_err(|e| Failure::new(format!("{}: {e}", plan.entrypoint.display())))?
            .to_string(),
    };
    Ok(serde_json::json!({
        "run": run,
        "name": found.manifest.name,
        "version": found.manifest.version,
        "digest": digest,
        "network": netinfo::describe(&plan.effective, None, false),
    }))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scan_command(can: &str, how: ScanArgs, out: &mut String) -> Result<ExitCode, Failure> {
    use scan::{Definition, Places};

    let home = home_dir()?;
    let home = std::fs::canonicalize(&home).unwrap_or(home);
    // The definition first, so a misspelt name fails before anything is pulled.
    let (label, definition, here, about) = match &how.scanner {
        Some(name) => {
            let config = cant_policy::Xdg::from_env(&home).config;
            let file = find_named(
                name,
                "scanners",
                "scanner definition",
                &config,
                Path::new(SYSTEM_SCANNERS_DIR),
            )
            .map_err(Failure::new)?;
            let text = std::fs::read_to_string(&file)
                .map_err(|e| Failure::new(format!("{}: {e}", file.display())))?;
            let definition = Definition::parse(&text, true)
                .map_err(|e| Failure::new(format!("{}: {e}", file.display())))?;
            let here = file
                .parent()
                .map(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()));
            let about = serde_json::json!({
                "name": name,
                "file": file,
                "sha256": cant_store::Digest::of_bytes(text.as_bytes()).to_string(),
            });
            (name.clone(), definition, here, about)
        }
        None => {
            let definition =
                Definition::ad_hoc(&how.command, &how.ok_exit).map_err(Failure::new)?;
            let about = serde_json::json!({ "name": null, "command": how.command });
            ("adhoc".to_string(), definition, None, about)
        }
    };
    let fetch = if how.offline {
        Fetch::Offline
    } else {
        Fetch::Missing
    };

    // Held until the report is stored: `cant gc` can't remove the can underneath the scan.
    let _store_lock = cant_pack::gc::lock_store_shared(&data_dir(&home));
    let (shown, can) = scanned_can(can, &home, fetch)?;
    cant_pack::gc::touch_used(&can.dir);
    // The scanner and converter, resolved (pulled if needed) for the record; each then runs as
    // a child `cant run`, which checks and approves it as any run does.
    let scanner = tool_facts(&definition.run, fetch)?;
    let converter = match &definition.convert {
        Some(c) => Some(tool_facts(&c.run, fetch)?),
        None => None,
    };

    let out_dir = if definition.uses_out() {
        Some(scan::out_dir().map_err(Failure::new)?)
    } else {
        None
    };
    let places = Places {
        root: can.root.clone(),
        sbom: can.dir.join("sbom.json"),
        out_dir: out_dir.clone(),
        here,
    };
    let result = run_scan(&definition, &places, &how);
    if let Some(dir) = &out_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
    let done = result?;

    let summary = scan::check_sarif(&done.sarif).map_err(scan_failed)?;
    let mut record = serde_json::json!({
        "record_version": 1,
        "can": {
            "reference": shown,
            "name": can.manifest.name,
            "version": can.manifest.version,
            "digest": can.digest.to_string(),
        },
        "definition": about,
        "scanner": {
            "tool": scanner,
            "args": done.scanner.args,
            "grants": done.scanner.grants,
            "exit": done.exit,
        },
        "converter": converter.map(|tool| serde_json::json!({
            "tool": tool,
            "args": done.converter.as_ref().map(|c| c.args.clone()),
        })),
        "started": scan::iso(done.started),
        "finished": scan::iso(done.finished),
        "tools": summary.tools,
        "results": summary.results,
        "levels": summary.levels,
        "security_severity": summary.severities,
    });
    if !summary.incomplete.is_empty() {
        record["incomplete"] = serde_json::json!(summary.incomplete);
    }
    let stored = scan::store(
        &can.dir.join("reports"),
        &label,
        done.started,
        &done.sarif,
        &record,
    )
    .map_err(Failure::new)?;
    // The scanner as its manifest names it: what a SARIF log says of its tool is up to the
    // tool (gitleaks 8.30 writes "v8.0.0"), and stays in the record.
    let named = |tool: &serde_json::Value| {
        format!(
            "{} {}",
            tool["name"].as_str().unwrap_or_default(),
            tool["version"].as_str().unwrap_or_default()
        )
    };
    let mut with = named(&record["scanner"]["tool"]);
    if !record["converter"].is_null() {
        with = format!(
            "{with}, converted by {}",
            named(&record["converter"]["tool"])
        );
    }
    outln!(
        out,
        "{} {} ({}), scanned with {with}: {}",
        can.manifest.name,
        can.manifest.version,
        can.digest,
        summary.line()
    );
    outln!(
        out,
        "report: {}",
        display_path(&stored.with_extension("sarif"), &home)
    );
    Ok(ExitCode::SUCCESS)
}

/// `cant lint`: runs `cant run` with the same arguments under the tracer (Linux) or with
/// Seatbelt reporting (macOS), then compares what the run did with the label
/// ([`lint::findings`]). The program's exit status is lint's. For a can, the findings are
/// stored as a report beside it.
#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
))]
fn lint_command(c: RunCommand, out: &mut String) -> Result<ExitCode, Failure> {
    #[cfg(target_os = "linux")]
    lint::trace::ptrace_allowed().map_err(Failure::new)?;
    let (cant, args) = split_command(c.command)?;
    if c.opts.explain {
        return Err(Failure::new(
            "cant lint runs the cant; for its policy, use cant run --explain",
        ));
    }
    let home = canonical_home()?;
    let fetch = if c.opts.offline {
        Fetch::Offline
    } else if c.opts.refresh {
        Fetch::Refresh
    } else {
        Fetch::Missing
    };
    // The label as `cant run` will apply it (pulled here first if needed).
    let (_found, _ctx, plan, _) = prepare(
        &cant,
        &args,
        &c.opts.grants,
        (&c.opts.allow_hosts, c.opts.allow_loopback),
        fetch,
    )?;
    let label = lint::Label::of(&plan.effective);
    let exe = std::env::current_exe()
        .map_err(|e| Failure::new(format!("cannot find the cant executable: {e}")))?;
    let dir = scan::out_dir().map_err(Failure::new)?;
    let hosts_log = dir.join("hosts.jsonl");
    // `cant run` with exactly the arguments `cant lint` was given.
    let given: Vec<OsString> = std::env::args_os()
        .skip(1)
        .skip_while(|a| a != "lint")
        .skip(1)
        .collect();
    let mut child = std::process::Command::new(&exe);
    child.arg("run").arg("--lint-log").arg(&hosts_log);
    #[cfg(target_os = "macos")]
    let tag = lint::seatbelt::new_tag().map_err(Failure::new)?;
    #[cfg(target_os = "macos")]
    child.arg("--lint-tag").arg(&tag);
    child.args(&given);
    let started = scan::now();
    #[cfg(target_os = "linux")]
    let traced = lint::trace::run(child, &exe);
    #[cfg(target_os = "macos")]
    let traced = lint::seatbelt::run(child, &exe, &dir, &tag);
    let finished = scan::now();
    let hosts = std::fs::read_to_string(&hosts_log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let traced = traced.map_err(Failure::new)?;

    let findings = lint::findings(
        &traced.events,
        &label,
        &lint::read_hosts(&hosts),
        &lint::user_may,
    );
    eprint!("{}", findings.text(&plan.cant, &|p| display_path(p, &home)));
    // A can keeps the findings as a report; a cant of this system's files has nothing to keep
    // them beside.
    if let Ok((shown, can)) = scanned_can(&cant, &home, Fetch::Pulled) {
        let _store_lock = cant_pack::gc::lock_store_shared(&data_dir(&home));
        let sarif = findings.sarif(install::own_version());
        let bytes = serde_json::to_vec_pretty(&sarif).map_err(|e| Failure::new(e.to_string()))?;
        let summary = scan::check_sarif(&bytes).map_err(Failure::new)?;
        let record = serde_json::json!({
            "record_version": 1,
            "can": {
                "reference": shown,
                "name": can.manifest.name,
                "version": can.manifest.version,
                "digest": can.digest.to_string(),
            },
            "definition": { "name": "lint" },
            "scanner": {
                "tool": {
                    "run": "cant lint",
                    "name": "cant lint",
                    "version": install::own_version(),
                    "digest": null,
                },
                "args": args.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>(),
                "grants": c.opts.grants.iter()
                    .map(|g| format!("{}:{}", g.path.display(), g.access))
                    .collect::<Vec<_>>(),
                "exit": traced.status,
            },
            "converter": null,
            "started": scan::iso(started),
            "finished": scan::iso(finished),
            "tools": summary.tools,
            "results": summary.results,
            "levels": summary.levels,
            "security_severity": summary.severities,
        });
        let stored = scan::store(&can.dir.join("reports"), "lint", started, &bytes, &record)
            .map_err(Failure::new)?;
        eprintln!(
            "lint: report {}",
            display_path(&stored.with_extension("sarif"), &home)
        );
    }
    let _ = out;
    Ok(ExitCode::from(u8::try_from(traced.status).unwrap_or(1)))
}

#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
)))]
fn lint_command(_c: RunCommand, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new(
        "cant lint needs Linux on x86_64 or aarch64 (its tracer reads those registers), or macOS",
    ))
}

/// What a finished scan produced.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
struct ScanRun {
    sarif: Vec<u8>,
    scanner: scan::Expanded,
    converter: Option<scan::Expanded>,
    exit: i32,
    started: i64,
    finished: i64,
}

/// Runs the scanner (and its converter) as child `cant run`s and returns the SARIF they made,
/// not yet checked.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_scan(
    definition: &scan::Definition,
    places: &scan::Places,
    how: &ScanArgs,
) -> Result<ScanRun, Failure> {
    let exe = std::env::current_exe()
        .map_err(|e| Failure::new(format!("cannot find the cant executable: {e}")))?;
    let mut options = Vec::new();
    if how.offline {
        options.push("--offline".to_string());
    }
    if let Some(name) = &how.approve_if_within {
        options.extend(["--approve-if-within".to_string(), name.clone()]);
    }
    let scanner = scan::expand(&definition.args, places).map_err(Failure::new)?;
    let started = scan::now();
    let to_file = places.out_dir.is_some();
    let (code, stdout) = scan::ChildRun {
        exe: &exe,
        options: &options,
        grants: &scanner.grants,
        run: &definition.run,
        args: &scanner.args,
    }
    .run(None, !to_file)
    .map_err(scan_failed)?;
    let exit = finished(&definition.run, code, &definition.ok_exit)?;
    let mut output = match &places.out_dir {
        Some(dir) => {
            let file = dir.join("report.sarif");
            let f = std::fs::File::open(&file).map_err(|e| {
                scan_failed(format!(
                    "{} wrote no report to {{out}} ({e})",
                    definition.run
                ))
            })?;
            scan::read_capped(f, scan::MAX_REPORT).map_err(scan_failed)?
        }
        None => stdout,
    };
    let converter = match &definition.convert {
        Some(step) => {
            let expanded = scan::expand(&step.args, places).map_err(Failure::new)?;
            let (code, converted) = scan::ChildRun {
                exe: &exe,
                options: &options,
                grants: &expanded.grants,
                run: &step.run,
                args: &expanded.args,
            }
            .run(Some(output), true)
            .map_err(scan_failed)?;
            finished(&step.run, code, &[0])?;
            output = converted;
            Some(expanded)
        }
        None => None,
    };
    Ok(ScanRun {
        sarif: output,
        scanner,
        converter,
        exit,
        started,
        finished: scan::now(),
    })
}

/// A child's exit code, if it means the program finished its work.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn finished(run: &str, code: Option<i32>, ok: &[i32]) -> Result<i32, Failure> {
    match code {
        Some(c) if ok.contains(&c) => Ok(c),
        Some(c) if c == i32::from(EXIT_CANT) => Err(scan_failed(format!(
            "cant didn't run {run} (its message is above)"
        ))),
        Some(c) => {
            let ok: Vec<String> = ok.iter().map(ToString::to_string).collect();
            Err(scan_failed(format!(
                "{run} exited with {c} (a finished scan exits with {})",
                ok.join(" or ")
            )))
        }
        None => Err(scan_failed(format!("{run} was killed by a signal"))),
    }
}

/// `cant scan --list [--json] CAN`: every report stored for the can, newest first. Never
/// downloads: a registry can must have been pulled.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scan_list(can: &str, json: bool, out: &mut String) -> Result<ExitCode, Failure> {
    let home = home_dir()?;
    let home = std::fs::canonicalize(&home).unwrap_or(home);
    let (shown, installed) = scanned_can(can, &home, Fetch::Pulled)?;
    let digest = installed.digest.to_string();
    let (reports, bad) = scan::stored(&installed.dir, &digest);
    for (path, why) in &bad {
        eprintln!("cant: {}: {why}", display_path(path, &home));
    }
    if json {
        let entries: Vec<serde_json::Value> = reports
            .iter()
            .map(|r| {
                let mut v = r.value.clone();
                v["record_file"] = serde_json::json!(r.record);
                v["sarif_file"] = serde_json::json!(r.sarif);
                v
            })
            .collect();
        let text =
            serde_json::to_string_pretty(&entries).map_err(|e| Failure::new(e.to_string()))?;
        outln!(out, "{text}");
        return Ok(ExitCode::SUCCESS);
    }
    let m = &installed.manifest;
    if reports.is_empty() {
        outln!(
            out,
            "no reports for {} {} ({}); run one with cant scan {shown} SCANNER",
            m.name,
            m.version,
            installed.digest
        );
        return Ok(ExitCode::SUCCESS);
    }
    outln!(
        out,
        "reports for {} {} ({}):",
        m.name,
        m.version,
        installed.digest
    );
    for r in &reports {
        let when = r.started.replacen('T', " ", 1).replace('Z', " UTC");
        outln!(
            out,
            "  {when}  {}: {} ({}; {})",
            r.label,
            r.summary.line(),
            r.tool,
            r.origin()
        );
        let file = match &r.sarif {
            Some(f) => display_path(f, &home),
            None => format!("{} (its report is missing)", display_path(&r.record, &home)),
        };
        outln!(out, "  {:width$}  {file}", "", width = when.len());
    }
    Ok(ExitCode::SUCCESS)
}

/// `cant scan --predicate CAN`: the reports scanned here, as attestation predicates.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scan_predicates(can: &str, out: &mut String) -> Result<ExitCode, Failure> {
    let home = home_dir()?;
    let (_, installed) = scanned_can(can, &home, Fetch::Pulled)?;
    let (reports, _) = scan::stored(&installed.dir, &installed.digest.to_string());
    let predicates = scan::predicates(&reports).map_err(Failure::new)?;
    let text =
        serde_json::to_string_pretty(&predicates).map_err(|e| Failure::new(e.to_string()))?;
    outln!(out, "{text}");
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn scan_predicates(_can: &str, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans run on Linux and macOS only"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn scan_list(_can: &str, _json: bool, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans run on Linux and macOS only"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn scan_command(_can: &str, _how: ScanArgs, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans run on Linux and macOS only"))
}

/// The preset that built an installed can (`org.cantainer.can.preset`), if `cant build` made it.
fn can_preset(home: &Path, digest: &str) -> Option<String> {
    let path = data_dir(home)
        .join("cans")
        .join(digest.trim_start_matches("sha256:"))
        .join("manifest.json");
    let m: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    m["annotations"]["org.cantainer.can.preset"]
        .as_str()
        .map(str::to_owned)
}

/// What a preset added to a can's label, and why (as `cant build --explain` shows it).
fn print_preset(out: &mut String, preset: &str) {
    let Some(additions) = build::canfile::preset_additions(preset) else {
        outln!(
            out,
            "built by:     cant build, preset {preset} (unknown to this cant)"
        );
        return;
    };
    outln!(out, "built by:     cant build, {preset} preset");
    if additions.is_empty() {
        outln!(out, "added by the {preset} preset: nothing");
    } else {
        outln!(out, "added by the {preset} preset:");
    }
    for a in additions {
        match a {
            build::canfile::Addition::EnvSet { name, value, why } => {
                outln!(out, "  env set {name}={value}: {why}");
            }
            build::canfile::Addition::EnvPass { name, why } => {
                outln!(out, "  env pass {name}: {why}");
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pack(name: &str, output: Option<PathBuf>, out: &mut String) -> Result<ExitCode, Failure> {
    let found = locate(name)?;
    let home = canonical_home()?;
    let output = output.unwrap_or_else(|| PathBuf::from(format!("{}.can", found.manifest.name)));
    if output.exists() {
        return Err(Failure::new(format!(
            "{} already exists; remove it or choose another with -o",
            output.display()
        )));
    }
    let packed = cant_pack::pack::pack(&found.manifest, &home, &output).map_err(|e| {
        let _ = std::fs::remove_dir_all(&output);
        Failure::new(format!("can't pack {}: {e}", found.manifest.name))
    })?;
    outln!(
        out,
        "packed {} {} into {}: {} files, {:.1} MB ({:.1} MB compressed), manifest {}",
        found.manifest.name,
        found.manifest.version,
        packed.dir.display(),
        packed.files,
        packed.bytes as f64 / 1e6,
        packed.stored as f64 / 1e6,
        packed.manifest_digest
    );
    for note in packed.notes {
        outln!(out, "note: {note}");
    }
    outln!(
        out,
        "run it with: cant run {} ARGS...",
        packed.dir.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn build_can(
    canfile: &Path,
    lock: bool,
    explain: bool,
    output: Option<PathBuf>,
    platform: Option<&str>,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let recipe = build::read(canfile).map_err(Failure::new)?;
    if explain {
        out.push_str(&build::explain(canfile, &recipe));
        return Ok(ExitCode::SUCCESS);
    }
    build_or_lock(canfile, &recipe, lock, output, platform, out)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn build_or_lock(
    canfile: &Path,
    recipe: &build::canfile::Recipe,
    lock: bool,
    output: Option<PathBuf>,
    platform: Option<&str>,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let home = canonical_home()?;
    // npm, pip and `strip` run sandboxed by this same `cant`; retries are printed as push and
    // pull print them.
    let ctx = build::Context {
        cant: std::env::current_exe()
            .map_err(|e| Failure::new(format!("can't find cant itself: {e}")))?,
        report: progress::report_build,
    };
    if lock {
        let pinned = build::lock(canfile, &home, &ctx)
            .map_err(|e| Failure::new(format!("can't lock: {e}")))?;
        outln!(out, "locked {}: pinned {pinned}", canfile.display());
        return Ok(ExitCode::SUCCESS);
    }
    let output = output.unwrap_or_else(|| PathBuf::from(format!("{}.can", recipe.canfile.name)));
    if output.exists() {
        return Err(Failure::new(format!(
            "{} already exists; remove it or choose another with -o",
            output.display()
        )));
    }
    let built = build::build(canfile, &home, &output, platform, &ctx)
        .map_err(|e| Failure::new(format!("can't build {}: {e}", recipe.canfile.name)))?;
    outln!(
        out,
        "built {} {} for {} into {}: {} files ({} stripped), {:.1} MB ({:.1} MB compressed), manifest {}",
        recipe.canfile.name,
        recipe.canfile.version,
        built.platform,
        output.display(),
        built.packed.files,
        built.stripped,
        built.packed.bytes as f64 / 1e6,
        built.packed.stored as f64 / 1e6,
        built.packed.manifest_digest
    );
    for note in &built.packed.notes {
        outln!(out, "note: {note}");
    }
    if built.platform.starts_with("darwin/") {
        outln!(
            out,
            "run it on a Mac with: cant run {} ARGS..., or join it with the Linux builds: cant merge",
            output.display()
        );
    } else {
        outln!(out, "run it with: cant run {} ARGS...", output.display());
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn build_or_lock(
    _canfile: &Path,
    _recipe: &build::canfile::Recipe,
    _lock: bool,
    _output: Option<PathBuf>,
    _platform: Option<&str>,
    _out: &mut String,
) -> Result<ExitCode, Failure> {
    Err(Failure::new(
        "cant build runs on Linux and macOS only; --explain works anywhere",
    ))
}

fn merge(cans: &[PathBuf], output: &Path, out: &mut String) -> Result<ExitCode, Failure> {
    if output.exists() {
        return Err(Failure::new(format!(
            "{} already exists; remove it or choose another with -o",
            output.display()
        )));
    }
    let merged = cant_pack::layout::merge(cans, output)
        .map_err(|e| Failure::new(format!("can't merge: {e}")))?;
    let platforms: Vec<String> = merged
        .platforms
        .iter()
        .map(|p| format!("{}/{}", p.os, p.architecture))
        .collect();
    outln!(
        out,
        "merged {} into {}: {} ({})",
        merged.name,
        merged.dir.display(),
        platforms.join(", "),
        merged.index_digest
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn push(
    can: &Path,
    reference: &str,
    tags: &[String],
    quiet: bool,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let r = cant_registry::parse(reference).map_err(|e| Failure::new(e.to_string()))?;
    check_sources(can)?;
    let meter = progress::Meter::new(
        format!("pushing {} to {reference}", can.display()),
        "uploading",
        "already there",
        quiet,
    );
    let result = cant_registry::push(can, &r, tags, &cant_registry::credentials(), &|e| {
        meter.event(e)
    });
    let (state, took) = meter.finish();
    let pushed = result.map_err(|e| {
        Failure::new(format!(
            "can't push {} to {reference}: {e} (running it again skips what's already there)",
            can.display()
        ))
    })?;
    outln!(
        out,
        "pushed {} to {reference} ({}): {} blobs uploaded, {} already there, {} sent in {}",
        can.display(),
        pushed.digest,
        pushed.uploaded,
        pushed.skipped,
        progress::size(state.moved_bytes),
        progress::duration(took)
    );
    if !tags.is_empty() {
        outln!(out, "also tagged: {}", tags.join(", "));
    }
    // Sign by digest: a tag can move between signing and pulling.
    outln!(
        out,
        "note: cant push doesn't sign; to sign it: cosign sign {}/{}@{}",
        r.registry(),
        r.repository(),
        pushed.digest
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pull(
    reference: &str,
    quiet: bool,
    sources: bool,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let home = canonical_home()?;
    let (lines, can) = pull_can(reference, &home, quiet)?;
    for line in lines {
        outln!(out, "{line}");
    }
    if sources {
        let sbom: serde_json::Value = std::fs::read(can.dir.join("sbom.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| Failure::new(format!("{reference} has no readable SBOM")))?;
        let dest = std::env::current_dir()
            .map_err(|e| Failure::new(format!("the current directory: {e}")))?
            .join(format!(
                "{}-{}-sources",
                can.manifest.name, can.manifest.version
            ));
        let cache = cache_dir(&home).join("sources");
        let (files, bytes) = download_sources(&sbom, &dest, &cache, build::allow_file_urls())
            .map_err(Failure::new)?;
        if files == 0 {
            outln!(out, "sources: its SBOM points to none");
        } else {
            outln!(
                out,
                "sources: {files} files, {}, in {} (each checked against the SHA-256 in its SBOM)",
                progress::size(bytes),
                display_path(&dest, &home)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Refuses to publish a can whose SBOM marks a package copyleft without saying where its
/// source is, in any of its builds (design/CANS.md §8). `cant build` points to every such
/// source; a can that fails this was made some other way, or by an older `cant`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_sources(can: &Path) -> Result<(), Failure> {
    let reader = cant_pack::layout::Reader::open(can)
        .map_err(|e| Failure::new(format!("{}: {e}", can.display())))?;
    let sboms = reader
        .sboms()
        .map_err(|e| Failure::new(format!("{}: {e}", can.display())))?;
    for (platform, bytes) in sboms {
        let sbom: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| Failure::new(format!("{}: the SBOM of {platform}: {e}", can.display())))?;
        let missing = cant_pack::sbom::copyleft_without_source(&sbom);
        if !missing.is_empty() {
            return Err(Failure::new(sources_refusal(can, &platform, &missing)));
        }
    }
    Ok(())
}

/// Why `cant push` won't publish a can: copyleft packages whose source it doesn't point to.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sources_refusal(can: &Path, platform: &str, missing: &[String]) -> String {
    format!(
        "won't push {}: in its {platform} build, {} {} under a copyleft license, and its SBOM \
         doesn't say where the source is; build it again with this cant (cant build --lock, \
         then cant build), which points to every source",
        can.display(),
        missing.join(", "),
        if missing.len() == 1 { "is" } else { "are" }
    )
}

/// The user's cache: `$XDG_CACHE_HOME/cantainer` (when absolute), else `~/.cache/cantainer`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn cache_dir(home: &Path) -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".cache"))
        .join("cantainer")
}

/// Downloads every source an SBOM points to into `dest`, each checked against its SHA-256 (and
/// kept in `cache`), under its URL's last path segment. Returns how many files, and their size.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn download_sources(
    sbom: &serde_json::Value,
    dest: &Path,
    cache: &Path,
    allow_file_urls: bool,
) -> Result<(usize, u64), String> {
    let refs = cant_pack::sbom::source_refs(sbom);
    if refs.is_empty() {
        return Ok((0, 0));
    }
    std::fs::create_dir_all(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let opts = cant_registry::fetch::Options {
        allow_file_urls,
        ..Default::default()
    };
    let mut bytes = 0;
    for r in &refs {
        let name = r
            .url
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty() && *n != "." && *n != ".." && !n.contains('\\'))
            .ok_or_else(|| format!("{}: no file name to save it as", r.url))?;
        let got = cant_registry::fetch::fetch(
            &r.url,
            &cant_registry::fetch::Expect::Sha256(r.sha256.clone()),
            cache,
            opts,
        )
        .map_err(|e| format!("source {}: {e}", r.url))?;
        let to = dest.join(name);
        std::fs::copy(&got.path, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        bytes += got.size;
    }
    Ok((refs.len(), bytes))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn push(
    _can: &Path,
    _reference: &str,
    _tags: &[String],
    _quiet: bool,
    _out: &mut String,
) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be pushed on Linux and macOS only"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn pull(
    _reference: &str,
    _quiet: bool,
    _sources: bool,
    _out: &mut String,
) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be pulled on Linux and macOS only"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn pack(_name: &str, _output: Option<PathBuf>, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be packed on Linux and macOS only"))
}

fn show(name: &str, out: &mut String) -> Result<ExitCode, Failure> {
    let found = locate(name)?;
    out.push_str(&found.text);
    if !found.text.ends_with('\n') {
        outln!(out);
    }
    Ok(ExitCode::SUCCESS)
}

/// The catalogs: Can Hub's, from the cache or fetched (cant_registry::catalog::load), and the
/// user's sources (all of them, or only `only`, Can Hub's included for its names: another
/// source's lookalikes are found against them). A source that can't be read is a warning,
/// unless it is `only` or none could be read. A debug build reads Can Hub's from
/// `CANT_CATALOG_URL` when set, and any source from a `file://` URL (tests).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn load_catalogs(
    args: CatalogArgs,
    home: &Path,
    only: Option<&str>,
) -> Result<Vec<cant_registry::catalog::Loaded>, Failure> {
    let theirs = sources::read(&cant_policy::Xdg::from_env(home).config).map_err(Failure::new)?;
    if let Some(o) = only
        && o != sources::OFFICIAL
        && !theirs.iter().any(|s| s.name == o)
    {
        return Err(Failure::new(format!(
            "no source named {}; see cant source list",
            discover::safe(o)
        )));
    }
    let mut official = cant_registry::catalog::official();
    official.url = build::service_base("CANT_CATALOG_URL", &official.url);
    let wanted = theirs
        .iter()
        .filter(|s| only.is_none_or(|o| o == s.name))
        .map(registry_source);
    let mut all = Vec::new();
    let mut first_error = None;
    for source in std::iter::once(official).chain(wanted) {
        match load_source(&source, args, home) {
            Ok(l) => {
                if let Some(w) = &l.warning {
                    eprintln!("cant: {w}");
                }
                all.push(l);
            }
            Err(e) if only == Some(source.name.as_str()) => return Err(e),
            Err(e) => {
                eprintln!("cant: {}", e.message);
                first_error.get_or_insert(e);
            }
        }
    }
    match (all.is_empty(), first_error) {
        (true, Some(e)) => Err(e),
        _ => Ok(all),
    }
}

/// A source the user added, as the catalog reader takes it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn registry_source(s: &sources::Source) -> cant_registry::catalog::Source {
    cant_registry::catalog::Source {
        name: s.name.clone(),
        url: s.url.clone(),
        namespace: s.namespace.clone(),
        signer: cant_registry::sigstore::Signer::Identity {
            identity: s.identity.clone(),
            issuer: s.issuer.clone(),
        },
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn load_source(
    source: &cant_registry::catalog::Source,
    args: CatalogArgs,
    home: &Path,
) -> Result<cant_registry::catalog::Loaded, Failure> {
    let opts = cant_registry::catalog::Options {
        offline: args.offline,
        refresh: args.refresh,
        allow_file_urls: cfg!(debug_assertions) && source.url.starts_with("file://"),
        ..Default::default()
    };
    cant_registry::catalog::load(
        source,
        &cache_dir(home).join("catalogs"),
        &data_dir(home),
        opts,
    )
    .map_err(|e| Failure::new(e.to_string()))
}

/// The columns a table may use: the terminal's (`COLUMNS`, else 100), or no limit when
/// stdout isn't a terminal.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn table_width() -> usize {
    use std::io::IsTerminal as _;
    if !std::io::stdout().is_terminal() {
        return usize::MAX / 2;
    }
    std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(100)
}

/// `cant search WORDS` (`canx search`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn search_command(
    words: &[String],
    category: Option<String>,
    network: Option<Network>,
    platform: Option<String>,
    source: Option<String>,
    args: CatalogArgs,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let filter = discover::Filter {
        words: words
            .iter()
            .flat_map(|w| w.split_whitespace())
            .map(str::to_lowercase)
            .collect(),
        category,
        network,
        platform,
        source,
    };
    let home = home_dir()?;
    let all = load_catalogs(args, &home, filter.source.as_deref())?;
    let shown = discover::select(&all, &filter);
    if args.json {
        let doc = discover::json(&all, &shown, None);
        outln!(
            out,
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| Failure::new(e.to_string()))?
        );
    } else {
        if !shown.is_empty() {
            out.push_str(&discover::table(&shown, table_width()));
        }
        let now = std::time::SystemTime::now();
        let listed: Vec<_> = all
            .iter()
            .filter(|l| filter.source.as_ref().is_none_or(|s| *s == l.source))
            .collect();
        let total: usize = listed.iter().map(|l| l.catalog.cans.len()).sum();
        let n = shown.len();
        let ages = match listed.as_slice() {
            [one] if one.source == sources::OFFICIAL => discover::age(one, now),
            _ => listed
                .iter()
                .map(|l| format!("{} {}", discover::safe(&l.source), discover::age(l, now)))
                .collect::<Vec<_>>()
                .join("; "),
        };
        eprintln!(
            "cant: {n} {} of {total}; {ages}",
            if n == 1 { "can" } else { "cans" },
        );
        if shown.iter().any(|h| h.lookalike.is_some()) {
            eprintln!(
                "cant: ! another source's can named like one of Cantainer's: see cant info NAME"
            );
        }
    }
    Ok(if shown.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// `cant info NAME [--verify]` (`canx info`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn info_command(
    name: &str,
    verify: bool,
    args: CatalogArgs,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let home = home_dir()?;
    let all = load_catalogs(args, &home, None)?;
    let Some(hit) = discover::find(&all, name) else {
        return Err(Failure::new(format!(
            "no can {} in the catalogs; look for one with: cant search {}",
            discover::safe(name),
            discover::safe(name)
        )));
    };
    let reference = hit.reference();
    let parsed = cant_registry::parse(&reference).map_err(|e| Failure::new(e.to_string()))?;
    let policy = cant_registry::trust::Policy::load(&home).map_err(Failure::new)?;
    let data = data_dir(&home);
    let can = match cant_registry::installed(&data, &parsed, &policy) {
        Ok(Some(can)) => Some(("in the store", can)),
        _ if verify => {
            let can = installed_or_pulled(&reference, &home, Fetch::Missing)?;
            Some(("just pulled", can))
        }
        _ => None,
    };
    let checked = can.map(|(from, can)| {
        let rights = cant_policy::Rights::of(&can.manifest);
        (
            from,
            discover::compare(hit.entry.rights.as_ref(), &rights),
            rights,
        )
    });
    if args.json {
        let verified = checked.as_ref().map(|(from, diffs, rights)| {
            serde_json::json!({"from": from, "reference": reference, "rights": rights, "differences": diffs})
        });
        let doc = discover::json(&all, &[hit], verified);
        outln!(
            out,
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| Failure::new(e.to_string()))?
        );
    } else {
        let facts = checked
            .as_ref()
            .map(|(from, diffs, _)| (*from, diffs.as_slice()));
        out.push_str(&discover::info(&hit, facts, std::time::SystemTime::now()));
    }
    let differ = checked.as_ref().is_some_and(|(_, d, _)| !d.is_empty());
    Ok(if differ {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// `cant source add|list|remove` (`canx source`).
fn source_command(action: SourceAction, out: &mut String) -> Result<ExitCode, Failure> {
    let home = home_dir()?;
    let config = cant_policy::Xdg::from_env(&home).config;
    match action {
        SourceAction::Add {
            name,
            url,
            identity,
            issuer,
            namespace,
        } => source_add(
            sources::Source {
                name,
                url,
                namespace: namespace.unwrap_or_default(),
                identity,
                issuer,
            },
            &home,
            out,
        ),
        SourceAction::List { json } => {
            let theirs = sources::read(&config).map_err(Failure::new)?;
            let official = sources::Source {
                name: sources::OFFICIAL.into(),
                url: "https://cantainer.github.io/cans/index.json".into(),
                namespace: canx::DEFAULT_NAMESPACE.into(),
                identity:
                    "https://github.com/cantainer/cans/.github/workflows/hub.yml@refs/heads/main"
                        .into(),
                issuer: sources::GITHUB_ISSUER.into(),
            };
            let all: Vec<&sources::Source> = std::iter::once(&official).chain(&theirs).collect();
            if json {
                let doc: Vec<serde_json::Value> = all
                    .iter()
                    .map(|s| {
                        let mut v = serde_json::to_value(s).unwrap_or_default();
                        v["built_in"] = (s.name == sources::OFFICIAL).into();
                        v
                    })
                    .collect();
                outln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| Failure::new(e.to_string()))?
                );
            } else {
                let w = all.iter().map(|s| s.name.len()).max().unwrap_or(4).max(4);
                let nw = all
                    .iter()
                    .map(|s| s.namespace.len())
                    .max()
                    .unwrap_or(9)
                    .max(9);
                outln!(out, "{:<w$}  {:<nw$}  CATALOG", "NAME", "NAMESPACE");
                for s in all {
                    let note = if s.name == sources::OFFICIAL {
                        " (built in)"
                    } else {
                        ""
                    };
                    outln!(out, "{:<w$}  {:<nw$}  {}{note}", s.name, s.namespace, s.url);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        SourceAction::Remove { name } => {
            if name == sources::OFFICIAL {
                return Err(Failure::new("Can Hub's catalog (cantainer) is built in"));
            }
            let mut theirs = sources::read(&config).map_err(Failure::new)?;
            let before = theirs.len();
            theirs.retain(|s| s.name != name);
            if theirs.len() == before {
                return Err(Failure::new(format!(
                    "no source named {}; see cant source list",
                    discover_safe(&name)
                )));
            }
            sources::write(&config, &theirs).map_err(Failure::new)?;
            let cache = cache_dir(&home).join("catalogs").join(&name);
            if let Err(e) = std::fs::remove_dir_all(&cache)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("cant: {}: {e}", cache.display());
            }
            outln!(
                out,
                "removed source {name}; names {name}/... no longer resolve (cans already pulled \
                 stay, by their full references)"
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Text for a terminal (discover::safe where catalogs exist).
fn discover_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// `cant source add`: checked, fetched, its signature verified, and only then written.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn source_add(
    mut new: sources::Source,
    home: &Path,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let config = cant_policy::Xdg::from_env(home).config;
    let theirs = sources::read(&config).map_err(Failure::new)?;
    sources::check_name(&new.name).map_err(Failure::new)?;
    let allow_files = cfg!(debug_assertions) && new.url.starts_with("file://");
    if new.namespace.is_empty() {
        new.namespace = cant_registry::catalog::namespace_of(&new.url, allow_files)
            .map_err(|e| Failure::new(format!("{}: {e}", new.url)))?;
    }
    sources::check(&new, &theirs).map_err(Failure::new)?;
    let args = CatalogArgs {
        json: false,
        offline: false,
        refresh: true,
    };
    let loaded = load_source(&registry_source(&new), args, home)
        .map_err(|e| Failure::new(format!("{}; source {} not added", e.message, new.name)))?;
    let mut all = theirs;
    all.push(new.clone());
    sources::write(&config, &all).map_err(Failure::new)?;
    let n = loaded.catalog.cans.len();
    outln!(
        out,
        "added source {}: {n} {} in {}, catalog signed by {}",
        new.name,
        if n == 1 { "can" } else { "cans" },
        new.namespace,
        discover::safe(&loaded.signer)
    );
    outln!(
        out,
        "its cans are named {}/NAME (cant search --source {})",
        new.name,
        new.name
    );
    let policy = cant_registry::trust::Policy::load(home).map_err(Failure::new)?;
    match policy.find(&format!("{}/x", new.namespace)) {
        Ok(entry) => outln!(out, "they are trusted by {}", entry.describe()),
        Err(_) => out.push_str(&discover::trust_rule(
            &new.namespace,
            &loaded.catalog.cans,
            &config.join("cantainer/policy.toml"),
        )),
    }
    Ok(ExitCode::SUCCESS)
}

/// `cant catalog build|check`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn catalog_command(action: CatalogAction, out: &mut String) -> Result<ExitCode, Failure> {
    let home = canonical_home()?;
    match action {
        CatalogAction::Build {
            name,
            namespace,
            url,
            output,
            canfiles,
        } => {
            let publisher = publish::Publisher {
                name,
                namespace,
                url,
            };
            let mut entries = Vec::with_capacity(canfiles.len());
            for file in &canfiles {
                let facts = catalog_facts(file, &publisher.namespace, &home)
                    .map_err(|e| Failure::new(format!("{}: {}", file.display(), e.message)))?;
                entries.push(publish::entry(&facts));
            }
            let generated = jiff::Timestamp::now()
                .round(jiff::Unit::Second)
                .map_err(|e| Failure::new(e.to_string()))?
                .to_string();
            let bytes = publish::document(&publisher, &generated, entries).map_err(Failure::new)?;
            match output {
                Some(path) => std::fs::write(&path, &bytes)
                    .map_err(|e| Failure::new(format!("{}: {e}", path.display())))?,
                None => out.push_str(&String::from_utf8_lossy(&bytes)),
            }
            eprintln!(
                "cant: {} {} in {}",
                canfiles.len(),
                if canfiles.len() == 1 { "can" } else { "cans" },
                publisher.namespace
            );
            Ok(ExitCode::SUCCESS)
        }
        CatalogAction::Check {
            catalog,
            identity,
            issuer,
            namespace,
            pull,
        } => catalog_check(&catalog, identity, issuer, namespace, pull, &home, out),
    }
}

/// What `cant catalog build` says about the can `file` builds: pulled from `namespace` at the
/// Canfile's version (again, so a moved tag is seen), and described from the registry.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn catalog_facts(file: &Path, namespace: &str, home: &Path) -> Result<publish::Facts, Failure> {
    let text = std::fs::read_to_string(file).map_err(|e| Failure::new(e.to_string()))?;
    let recipe = build::canfile::parse(
        &text,
        build::canfile::Options {
            allow_file_urls: build::allow_file_urls(),
        },
    )
    .map_err(|e| Failure::new(e.join("; ")))?;
    let c = &recipe.canfile;
    let reference = format!("{namespace}/{}:{}", c.name, c.version);
    let r = cant_registry::parse(&reference).map_err(|e| Failure::new(e.to_string()))?;
    let can = installed_or_pulled(&reference, home, Fetch::Refresh)?;
    if can.manifest.name != c.name || can.manifest.version != c.version {
        return Err(Failure::new(format!(
            "{reference} is {} {}, not what the Canfile builds",
            can.manifest.name, can.manifest.version
        )));
    }
    let remote = cant_registry::remote(&r, &cant_registry::credentials(), &|_| {})
        .map_err(|e| Failure::new(e.to_string()))?;
    let data = data_dir(home);
    let pin = cant_registry::pin(&data, &r);
    if pin.as_ref().is_none_or(|p| p.index != remote.index) {
        return Err(Failure::new(format!(
            "{reference} moved while the catalog was made (pulled {}, now {}); run it again",
            pin.map(|p| p.index).unwrap_or_default(),
            remote.index
        )));
    }
    let signer = cant_registry::signature(&data, &r)
        .ok()
        .flatten()
        .and_then(|rec| publish::signer_of(&rec));
    Ok(publish::Facts {
        name: c.name.clone(),
        version: c.version.clone(),
        description: can
            .manifest
            .description
            .clone()
            .unwrap_or_else(|| c.description.clone()),
        about: c.about.clone(),
        source: recipe.source.clone(),
        remote,
        rights: cant_policy::Rights::of(&can.manifest),
        signer,
        sbom: cant_pack::sbom::Summary::read(&can.dir).ok(),
    })
}

/// `cant catalog check`: problems one per line; exit 1 when there are any.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn catalog_check(
    catalog: &str,
    identity: String,
    issuer: String,
    namespace: Option<String>,
    pull: bool,
    home: &Path,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let (bytes, bundle) = if catalog.starts_with("https://") || catalog.starts_with("file://") {
        let allow = cfg!(debug_assertions) && catalog.starts_with("file://");
        cant_registry::catalog::fetch_signed(catalog, allow).map_err(Failure::new)?
    } else {
        let bytes = std::fs::read(catalog).map_err(|e| Failure::new(format!("{catalog}: {e}")))?;
        let sig = format!("{catalog}.sigstore.json");
        let bundle =
            std::fs::read_to_string(&sig).map_err(|e| Failure::new(format!("{sig}: {e}")))?;
        (bytes, bundle)
    };
    let signer = cant_registry::sigstore::Signer::Identity { identity, issuer };
    let (cat, who) = cant_registry::catalog::checked(
        &bytes,
        &bundle,
        namespace.as_deref(),
        &signer,
        &data_dir(home),
    )
    .map_err(|e| Failure::new(format!("{catalog}: {e}")))?;
    let ns = cat.publisher.namespace.clone();
    outln!(
        out,
        "{}: {} {} in {}, generated {}, signed by {}",
        discover::safe(catalog),
        cat.cans.len(),
        if cat.cans.len() == 1 { "can" } else { "cans" },
        discover::safe(&ns),
        discover::safe(&cat.generated),
        discover::safe(&who)
    );
    let mut problems = Vec::new();
    if ns != canx::DEFAULT_NAMESPACE {
        let args = CatalogArgs {
            json: false,
            offline: false,
            refresh: false,
        };
        match load_catalogs(args, home, Some(sources::OFFICIAL)) {
            Ok(official) => {
                let names: Vec<&str> = official
                    .iter()
                    .flat_map(|l| l.catalog.cans.iter().map(|e| e.name.as_str()))
                    .collect();
                problems.extend(publish::lookalikes(&cat, &names));
            }
            Err(e) => eprintln!("cant: lookalikes not checked: {}", e.message),
        }
    }
    if pull {
        let data = data_dir(home);
        for e in &cat.cans {
            let reference = e.reference(&cat, &e.latest);
            let can = match installed_or_pulled(&reference, home, Fetch::Refresh) {
                Ok(can) => can,
                Err(err) => {
                    problems.push(format!("{}: {}", discover::safe(&reference), err.message));
                    continue;
                }
            };
            let r = cant_registry::parse(&reference).map_err(|x| Failure::new(x.to_string()))?;
            let pinned = cant_registry::pin(&data, &r).map(|p| p.index);
            let actual = cant_registry::signature(&data, &r)
                .ok()
                .flatten()
                .and_then(|rec| publish::signer_of(&rec));
            let diffs = publish::differences(
                e,
                &cant_policy::Rights::of(&can.manifest),
                pinned.as_deref(),
                actual,
            );
            if diffs.is_empty() {
                outln!(
                    out,
                    "{}: checked, as the catalog says",
                    discover::safe(&reference)
                );
            }
            for d in diffs {
                problems.push(format!("{}: {d}", discover::safe(&reference)));
            }
        }
    }
    for p in &problems {
        outln!(out, "wrong: {p}");
    }
    Ok(if problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn catalog_command(_action: CatalogAction, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("catalogs are made on Linux and macOS only"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn source_add(_new: sources::Source, _home: &Path, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be found on Linux and macOS only"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn search_command(
    _words: &[String],
    _category: Option<String>,
    _network: Option<Network>,
    _platform: Option<String>,
    _source: Option<String>,
    _args: CatalogArgs,
    _out: &mut String,
) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be found on Linux and macOS only"))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn info_command(
    _name: &str,
    _verify: bool,
    _args: CatalogArgs,
    _out: &mut String,
) -> Result<ExitCode, Failure> {
    Err(Failure::new("cans can be found on Linux and macOS only"))
}

fn list(out: &mut String) -> Result<ExitCode, Failure> {
    for entry in Catalog::standard(&home_dir()?).list() {
        let description = entry
            .description
            .unwrap_or_else(|e| format!("(invalid: {e})"));
        outln!(out, "{:<12} {description:<60} {}", entry.name, entry.source);
    }
    Ok(ExitCode::SUCCESS)
}

fn new(program: &str, force: bool, out: &mut String) -> Result<ExitCode, Failure> {
    let (name, entry, found) = if program.contains('/') {
        let found =
            std::fs::canonicalize(program).map_err(|e| Failure::new(format!("{program}: {e}")))?;
        let name = found
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| Failure::new(format!("{program}: no usable file name")))?;
        (name, found.display().to_string(), found)
    } else {
        let found = cant_policy::find_program(program).ok_or_else(|| {
            Failure::new(format!(
                "no program `{program}` in {}; give its absolute path instead",
                cant_policy::program_dirs_text()
            ))
        })?;
        (program.to_owned(), program.to_owned(), found)
    };
    cant_manifest::validate_name(&name).map_err(Failure::new)?;

    let catalog = Catalog::standard(&home_dir()?);
    let dest = scaffold::destination(&catalog.dirs[0], &name);
    if !force {
        if dest.exists() {
            return Err(Failure::new(format!(
                "{} already exists (--force overwrites it)",
                dest.display()
            )));
        }
        if catalog::BUILTIN.iter().any(|(n, _)| *n == name) {
            return Err(Failure::new(format!(
                "`{name}` has a built-in manifest; to customize it: cant show {name} > {} \
                 (--force writes an empty one instead)",
                dest.display()
            )));
        }
    }
    let dir = dest.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| Failure::new(format!("{}: {e}", dir.display())))?;
    std::fs::write(&dest, scaffold::template(&name, &entry, &found))
        .map_err(|e| Failure::new(format!("{}: {e}", dest.display())))?;
    outln!(out, "wrote {}", dest.display());
    outln!(
        out,
        "It denies everything. Edit it, then check a run with: cant run --explain {name} ARGS..."
    );
    Ok(ExitCode::SUCCESS)
}

/// Runs a generator that writes bytes (completions, man page) into the output buffer.
fn generated(
    out: &mut String,
    generate: impl FnOnce(&mut Vec<u8>) -> std::io::Result<()>,
) -> Result<ExitCode, Failure> {
    let mut buf = Vec::new();
    generate(&mut buf).map_err(|e| Failure::new(e.to_string()))?;
    out.push_str(&String::from_utf8_lossy(&buf));
    Ok(ExitCode::SUCCESS)
}

/// `cant proxy`: serves until killed. The listening address goes to stdout at once, one line
/// per decision to stderr.
fn proxy(
    allow: &[String],
    listen: std::net::SocketAddr,
    upstream: Option<&str>,
    no_upstream: Option<&str>,
) -> Result<ExitCode, Failure> {
    if !listen.ip().is_loopback() {
        return Err(Failure::new(format!(
            "won't listen on {listen}: anyone on the network could use the proxy; use a \
             loopback address"
        )));
    }
    let allow = allow
        .iter()
        .map(|e| {
            cant_manifest::net::HostPort::parse(e)
                .map_err(|why| Failure::new(format!("--allow `{e}` {why}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let upstream = upstream
        .map(cant_proxy::Upstream::parse)
        .transpose()
        .map_err(Failure::new)?;
    let listener = std::net::TcpListener::bind(listen)
        .map_err(|e| Failure::new(format!("listen on {listen}: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| Failure::new(e.to_string()))?;
    let rules = cant_proxy::Rules {
        allow,
        upstream,
        no_upstream: cant_proxy::NoProxy::parse(no_upstream.unwrap_or("")),
        ..cant_proxy::Rules::default()
    };
    let log: cant_proxy::Log =
        std::sync::Arc::new(|d: &cant_proxy::Decision| eprintln!("cant proxy: {d}"));
    {
        use std::io::Write as _;
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "{addr}");
        let _ = o.flush();
    }
    eprintln!(
        "cant proxy: listening on {addr}; advisory only (a program outside a cant's network \
         namespace can ignore it): HTTPS_PROXY=http://{addr}"
    );
    // Until a signal says stop; then return normally (a clean exit, not a kill).
    let mut signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGHUP,
    ])
    .map_err(|e| Failure::new(format!("can't wait for signals: {e}")))?;
    let _server = cant_proxy::Proxy::new(rules, log).serve(listener);
    let _ = signals.forever().next();
    eprintln!("cant proxy: stopped");
    Ok(ExitCode::SUCCESS)
}

fn install_command(
    dir: Option<PathBuf>,
    system: bool,
    force: bool,
    out: &mut String,
) -> Result<ExitCode, Failure> {
    let source = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| Failure::new(format!("can't find this program's path: {e}")))?;
    let request = install::Request {
        source,
        dir,
        system,
        force,
    };
    let said = install::install(&install::Host::real(), &request).map_err(Failure::new)?;
    outln!(out, "{}", said.trim_end());
    Ok(ExitCode::SUCCESS)
}

fn setup_apparmor(print: bool, remove: bool, out: &mut String) -> Result<ExitCode, Failure> {
    let action = match (print, remove) {
        (true, _) => apparmor::Action::Print,
        (_, true) => apparmor::Action::Remove,
        _ => apparmor::Action::Install,
    };
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| Failure::new(format!("can't find this program's path: {e}")))?;
    let said = apparmor::setup(&apparmor::Host::real(), &exe, action).map_err(Failure::new)?;
    outln!(out, "{}", said.trim_end());
    Ok(ExitCode::SUCCESS)
}

/// `cant check --hardlinks DIR` ([`hardlinks`]).
#[cfg(unix)]
fn check_hardlinks(dir: &Path, out: &mut String) -> Result<ExitCode, Failure> {
    let dir =
        std::fs::canonicalize(dir).map_err(|e| Failure::new(format!("{}: {e}", dir.display())))?;
    #[cfg(target_os = "linux")]
    let (trees, mounts) = (
        cant_launch::readonly::trees_under(&dir),
        match netinfo::probe_readonly() {
            Some(Ok(())) => Ok(()),
            Some(Err(f)) => Err(f.to_string()),
            None => Err("the probe couldn't run".to_string()),
        },
    );
    // Seatbelt has no such mounts: every hard link counts.
    #[cfg(not(target_os = "linux"))]
    let (trees, mounts): (Vec<PathBuf>, Result<(), String>) = (Vec::new(), Ok(()));
    let found = hardlinks::scan(&dir, &trees)
        .map_err(|e| Failure::new(format!("{}: {e}", dir.display())))?;
    let note = (!cfg!(target_os = "linux")).then_some(
        "on macOS, package trees (node_modules, virtualenvs) aren't mounted read-only: their \
         hard links count like any other",
    );
    Ok(if hardlinks::report(out, &dir, &found, &mounts, note) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[cfg(not(unix))]
fn check_hardlinks(dir: &Path, _out: &mut String) -> Result<ExitCode, Failure> {
    Err(Failure::new(format!(
        "{}: hard links are checked on Linux and macOS only",
        dir.display()
    )))
}

fn check(out: &mut String) -> ExitCode {
    // macOS only: on Linux `probe_kernel` applies a Landlock ruleset to this process, which
    // must come after the package-tree probe below.
    #[cfg(target_os = "macos")]
    if let Some((version, ok)) = cant_launch::probe_kernel().seatbelt {
        // macOS: a Seatbelt profile instead of Landlock and seccomp (Phase 12).
        outln!(
            out,
            "system:   macOS {} on {}",
            version.as_deref().unwrap_or("(version unknown)"),
            std::env::consts::ARCH
        );
        return match ok {
            Ok(()) => {
                outln!(
                    out,
                    "sandbox:  Seatbelt (a profile per cant, applied in-process)"
                );
                outln!(
                    out,
                    "network:  on or off, or host allow lists (enforced: a filtering proxy is \
                     the only way out)"
                );
                outln!(out, "ok: cants can run here");
                ExitCode::SUCCESS
            }
            Err(why) => {
                outln!(out, "sandbox:  {why}");
                outln!(out, "cants cannot run here");
                ExitCode::from(1)
            }
        };
    }
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| std::env::consts::OS.to_owned());
    outln!(out, "kernel:   {release}");
    // First: the Landlock probe below restricts this process, and children of a
    // Landlock-restricted process can't mount.
    let readonly = netinfo::probe_readonly();
    let support = cant_launch::probe_kernel();
    let (landlock, landlock_ok) = landlock_line(support.landlock_abi);
    let (seccomp, seccomp_ok) = seccomp_line(support.seccomp_arch);
    outln!(out, "landlock: {landlock}");
    outln!(out, "seccomp:  {seccomp}");
    let ok = landlock_ok && seccomp_ok;
    let probe = netinfo::probe();
    outln!(
        out,
        "netns:    {}",
        match &probe {
            Some(Ok(())) =>
                "user + network namespaces work (host allowlists are enforced)".to_string(),
            other => netinfo::host_limits(other.as_ref(), &cant_launch::netns::facts()),
        }
    );
    outln!(
        out,
        "pkgtrees: {}",
        netinfo::readonly_line(readonly.as_ref())
    );
    verdict_line(out, ok)
}

/// `cant check`'s Landlock line, and whether that ABI is enough.
fn landlock_line(abi: Option<i32>) -> (String, bool) {
    match abi {
        Some(abi) if abi >= 4 => (format!("ABI {abi} (filesystem and TCP rules)"), true),
        Some(abi) if abi >= 3 => (
            format!("ABI {abi} (filesystem rules; no TCP rules, seccomp blocks network)"),
            true,
        ),
        Some(abi) => (
            format!("ABI {abi} (too old: at least 3 / Linux 6.2 is required)"),
            false,
        ),
        None => (
            "not available (kernel without Landlock, or not in the `lsm=` list)".to_string(),
            false,
        ),
    }
}

/// `cant check`'s seccomp line, and whether seccomp works here.
fn seccomp_line(supported: bool) -> (String, bool) {
    let arch = std::env::consts::ARCH;
    if supported {
        (format!("supported on {arch}"), true)
    } else {
        (format!("not supported on {arch}"), false)
    }
}

/// `cant check`'s last line and exit code.
fn verdict_line(out: &mut String, ok: bool) -> ExitCode {
    if ok {
        outln!(out, "ok: cants can run here");
        ExitCode::SUCCESS
    } else {
        outln!(out, "cants cannot run here");
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_supervisors_probe_decides_the_read_only_mounts() {
        let never = || -> bool { panic!("probed although the supervisor said") };
        assert!(readonly_lock(Some("ok".as_ref()), false, never));
        assert!(!readonly_lock(Some("no".as_ref()), true, never));
        assert!(readonly_lock(None, true, never));
        assert!(readonly_lock(None, false, || true));
        assert!(!readonly_lock(None, false, || false));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn canx_and_the_catalog_agree_on_reserved_words_and_the_namespace() {
        assert_eq!(RESERVED, cant_registry::catalog::RESERVED);
        assert_eq!(
            cant_registry::catalog::official().namespace,
            canx::DEFAULT_NAMESPACE
        );
        let words = |w: &[&str]| w.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(reserved_command(&words(&["canx", "server-memory"]), true).is_none());
        assert!(reserved_command(&words(&["canx"]), true).is_none());
        assert!(matches!(
            reserved_command(&words(&["canx", "update"]), true),
            Some(Err(f)) if f.message.contains("canx -- update")
        ));
        // `cant x` is the same.
        assert!(matches!(
            reserved_command(&words(&["cant", "x", "update"]), false),
            Some(Err(f)) if f.message.starts_with("`cant x update` isn't a command yet")
                && f.message.ends_with("cant x -- update")
        ));
        assert!(matches!(
            reserved_command(&words(&["cant", "x", "search", "memory"]), false),
            Some(Ok(Command::Search { words, .. })) if words == ["memory"]
        ));
        assert!(matches!(
            reserved_command(&words(&["cant", "x", "source", "list"]), false),
            Some(Ok(Command::Source { .. }))
        ));
        for runs in [
            &["cant", "x", "--", "update"][..],
            &["cant", "x", "server-memory", "-v"],
            &["cant", "x"],
            &["cant", "search", "x"],
            &["cant", "run", "update"],
        ] {
            assert!(reserved_command(&words(runs), false).is_none(), "{runs:?}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn push_refuses_what_isnt_a_can_and_cans_never_pulled_have_no_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.can");
        let e = check_sources(&missing).expect_err("missing");
        assert!(
            e.message.starts_with(&missing.display().to_string()),
            "{}",
            e.message
        );
        std::fs::create_dir(&missing).expect("mkdir");
        std::fs::write(missing.join("oci-layout"), "{\"imageLayoutVersion\":\"9\"}")
            .expect("write");
        let e = check_sources(&missing).expect_err("not a layout");
        assert!(
            e.message.contains("unsupported OCI layout version"),
            "{}",
            e.message
        );

        let reference = cant_registry::parse("ghcr.io/cantainer/server-memory:2").expect("ref");
        let e = signature_record("server-memory", &reference, dir.path()).expect_err("no record");
        assert_eq!(
            e.message,
            "server-memory has no signature record; pull it again: cant pull server-memory"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sources_are_downloaded_checked_and_named_by_their_url() {
        assert_eq!(
            super::sources_refusal(
                std::path::Path::new("x.can"),
                "linux/arm64",
                &["libc6 2.41".into()]
            ),
            "won't push x.can: in its linux/arm64 build, libc6 2.41 is under a copyleft license, \
             and its SBOM doesn't say where the source is; build it again with this cant \
             (cant build --lock, then cant build), which points to every source"
        );
        assert!(
            super::sources_refusal(
                std::path::Path::new("x.can"),
                "p",
                &["a 1".into(), "b 2".into()]
            )
            .contains("a 1, b 2 are under")
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("upstream");
        std::fs::create_dir_all(&src).expect("mkdir");
        std::fs::write(src.join("glibc_2.41.orig.tar.xz"), b"glibc source").expect("write");
        std::fs::write(src.join("x.dsc"), b"dsc").expect("write");
        let sha = |b: &[u8]| cant_store::Digest::of_bytes(b).hex();
        let url = |n: &str| format!("file://{}/{n}", src.display());
        let sbom = |refs: serde_json::Value| serde_json::json!({"components": [{"externalReferences": refs}]});
        let reference = |u: String, h: String| {
            serde_json::json!({
                "type": "source-distribution", "url": u, "hashes": [{"alg": "SHA-256", "content": h}]
            })
        };
        let dest = dir.path().join("out");
        let cache = dir.path().join("cache");
        let good = sbom(serde_json::json!([
            reference(url("glibc_2.41.orig.tar.xz"), sha(b"glibc source")),
            reference(url("x.dsc"), sha(b"dsc")),
        ]));
        assert_eq!(
            super::download_sources(&good, &dest, &cache, true).expect("downloaded"),
            (2, 15)
        );
        assert_eq!(
            std::fs::read(dest.join("glibc_2.41.orig.tar.xz")).expect("read"),
            b"glibc source"
        );
        // Nothing to download: no directory made.
        let none = dir.path().join("none");
        assert_eq!(
            super::download_sources(&serde_json::json!({}), &none, &cache, true).expect("none"),
            (0, 0)
        );
        assert!(!none.exists());
        // A file that doesn't match its SHA-256 is refused.
        let wrong = sbom(serde_json::json!([reference(url("x.dsc"), sha(b"other"))]));
        let e = super::download_sources(&wrong, &dest, &cache, true).expect_err("mismatch");
        assert!(e.starts_with(&format!("source {}", url("x.dsc"))), "{e}");
        // A URL without a file name to save it as.
        let nameless = sbom(serde_json::json!([reference(
            format!("file://{}/", src.display()),
            sha(b"")
        )]));
        let e = super::download_sources(&nameless, &dest, &cache, true).expect_err("nameless");
        assert!(e.contains("no file name"), "{e}");
        // Released builds fetch https only (a file already in the cache, found by its hash,
        // is used as it is).
        let fresh = dir.path().join("fresh-cache");
        let e = super::download_sources(&good, &dest, &fresh, false).expect_err("https only");
        assert!(e.contains("only https://"), "{e}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn copyleft_parts_are_listed_on_one_line() {
        assert_eq!(super::copyleft_line(&[]), None);
        assert_eq!(
            super::copyleft_line(&["libc6 2.41-12".into(), "libstdc++6 14.2.0-19".into()])
                .as_deref(),
            Some(
                "copyleft: libc6 2.41-12, libstdc++6 14.2.0-19 (their licenses ask for the \
                 source to be available)"
            )
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn days_since_counts_whole_days() {
        assert_eq!(
            days_since("1970-01-01T00:00:00Z").map(|d| d > 20_000),
            Some(true)
        );
        let today = days_since("1970-01-01").expect("epoch");
        assert_eq!(days_since("1970-01-11"), Some(today - 10));
        assert_eq!(days_since("2000-03-01"), Some(today - 11_017));
        for bad in [
            "",
            "2026-13-01",
            "2026-00-10",
            "2026-01-32",
            "abcd-ef-gh",
            "2026-1-1",
        ] {
            assert_eq!(days_since(bad), None, "{bad}");
        }
    }

    #[test]
    fn approval_policies_are_names_never_paths() {
        for ok in ["agent", "ci-2", "team.strict", "A_b"] {
            assert_eq!(policy_name(ok), Ok(ok.to_string()));
        }
        for (bad, hint) in [
            ("./p.toml", "approve/p.toml and pass p"),
            ("/abs/agent", "approve/agent.toml and pass agent"),
            ("p.toml", "approve/p.toml and pass p"),
            ("a/b", "approve/b.toml and pass b"),
            ("..", "approve/NAME.toml and pass NAME"),
            (".hidden", "approve/NAME.toml and pass NAME"),
            ("", "approve/NAME.toml and pass NAME"),
            ("x y", "approve/NAME.toml and pass NAME"),
        ] {
            let e = policy_name(bad).expect_err(bad);
            assert!(
                e.starts_with("takes a policy name, not a file"),
                "{bad}: {e}"
            );
            assert!(e.ends_with(hint), "{bad}: {e}");
        }
        // On the command line, for `cant run` and `canx` alike (after the reference, an
        // option is the program's).
        let Err(e) = Cli::try_parse_from(["cant", "run", "--approve-if-within", "./p.toml", "x"])
        else {
            panic!("a path was accepted");
        };
        let e = e.to_string();
        assert!(e.contains("takes a policy name"), "{e}");
        assert!(CanxCli::try_parse_from(["canx", "--approve-if-within", "./p.toml", "x"]).is_err());
        let c = CanxCli::try_parse_from(["canx", "x", "--approve-if-within", "./p.toml"])
            .expect("the program's option");
        assert!(c.x.opts.approve_if_within.is_none());
        let c =
            CanxCli::try_parse_from(["canx", "--approve-if-within", "agent", "x"]).expect("parse");
        assert_eq!(c.x.opts.approve_if_within.as_deref(), Some("agent"));
    }

    #[test]
    fn scanner_definitions_are_names_found_like_policies() {
        assert_eq!(scanner_name("gitleaks"), Ok("gitleaks".to_string()));
        assert_eq!(
            scanner_name("./gitleaks.toml"),
            Err("takes a scanner name, not a file: put the scanner in \
                 ~/.config/cantainer/scanners/gitleaks.toml and pass gitleaks"
                .to_string())
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("config");
        let system = dir.path().join("system");
        let e =
            find_named("gl", "scanners", "scanner definition", &config, &system).expect_err("none");
        assert!(
            e.starts_with("no scanner definition named gl (looked for "),
            "{e}"
        );
        let file = config.join("cantainer/scanners/gl.toml");
        std::fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
        std::fs::write(&file, "run = \"x\"\n").expect("write");
        assert_eq!(
            find_named("gl", "scanners", "scanner definition", &config, &system),
            Ok(file)
        );
        // `cant scan`'s two forms, and what clap refuses.
        let Command::Scan {
            scanner, command, ..
        } = Cli::try_parse_from(["cant", "scan", "x.can", "gl"])
            .expect("parse")
            .command
        else {
            panic!("not scan");
        };
        assert_eq!((scanner.as_deref(), command.len()), (Some("gl"), 0));
        let Command::Scan { list, json, .. } =
            Cli::try_parse_from(["cant", "scan", "--list", "--json", "x.can"])
                .expect("parse")
                .command
        else {
            panic!("not scan");
        };
        assert!(list && json);
        let Command::Scan {
            scanner,
            command,
            ok_exit,
            ..
        } = Cli::try_parse_from([
            "cant",
            "scan",
            "--ok-exit",
            "1",
            "x.can",
            "--",
            "s",
            "{root}",
        ])
        .expect("parse")
        .command
        else {
            panic!("not scan");
        };
        assert_eq!(
            (scanner, command, ok_exit),
            (None, vec!["s".into(), "{root}".into()], vec![1])
        );
        for bad in [
            &["cant", "scan", "x.can"][..],
            &["cant", "scan", "x.can", "gl", "--", "s"],
            &["cant", "scan", "--ok-exit", "1", "x.can", "gl"],
            &["cant", "scan", "--list", "x.can", "gl"],
            &["cant", "scan", "--list", "x.can", "--", "s"],
            &["cant", "scan", "--list", "--offline", "x.can"],
            &["cant", "scan", "--json", "x.can", "gl"],
        ] {
            assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn approval_policies_are_found_in_the_user_then_the_system_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("config");
        let system = dir.path().join("system");
        let user_file = config.join("cantainer/approve/agent.toml");
        let system_file = system.join("agent.toml");
        let e = find_within("agent", &config, &system).expect_err("none yet");
        assert_eq!(
            e,
            format!(
                "no approval policy named agent (looked for {} and {})",
                user_file.display(),
                system_file.display()
            )
        );
        std::fs::create_dir_all(&system).expect("mkdir");
        std::fs::write(&system_file, "[allow]\n").expect("write");
        assert_eq!(find_within("agent", &config, &system), Ok(system_file));
        std::fs::create_dir_all(user_file.parent().expect("parent")).expect("mkdir");
        std::fs::write(&user_file, "[allow]\n").expect("write");
        assert_eq!(find_within("agent", &config, &system), Ok(user_file));
    }

    #[test]
    fn canx_options_stop_at_the_reference() {
        let c = CanxCli::try_parse_from([
            "canx",
            "--grant",
            "/tmp/x:rw",
            "--allow-ports-only",
            "ghcr.io/a/b:1",
            "--explain",
            "-y",
        ])
        .expect("parse");
        assert_eq!(c.x.command, ["ghcr.io/a/b:1", "--explain", "-y"]);
        assert!(c.x.allow_ports_only && !c.x.opts.explain);
        assert_eq!(c.x.opts.grants.len(), 1);
        // A reference is required; `cant`'s subcommands mean nothing to canx.
        assert!(CanxCli::try_parse_from(["canx"]).is_err());
        let c = CanxCli::try_parse_from(["canx", "run", "x"]).expect("parse");
        assert_eq!(c.x.command, ["run", "x"]);
        // `cant run` the same: options after the name are the program's.
        let Command::Run(r) =
            Cli::try_parse_from(["cant", "run", "--explain", "grep", "--explain", "-y"])
                .expect("parse")
                .command
        else {
            panic!("not run");
        };
        assert!(r.opts.explain);
        assert_eq!(r.command, ["grep", "--explain", "-y"]);
        assert!(Cli::try_parse_from(["cant", "x", "server-memory", "-v"]).is_ok());
        Cli::command().debug_assert();
        CanxCli::command().debug_assert();
    }

    #[test]
    fn the_name_is_text_and_not_an_option() {
        let (name, rest) = split_command(vec!["grep".into(), "-v".into()]).expect("split");
        assert_eq!((name.as_str(), rest), ("grep", vec![OsString::from("-v")]));
        let e = split_command(vec!["--typo".into()]).expect_err("option");
        assert!(
            e.message.starts_with("unknown option --typo"),
            "{}",
            e.message
        );
        use std::os::unix::ffi::OsStringExt as _;
        let e = split_command(vec![OsString::from_vec(vec![0xff])]).expect_err("utf8");
        assert!(e.message.ends_with("is not valid UTF-8"), "{}", e.message);
    }

    #[test]
    fn check_reports_each_landlock_abi_and_seccomp() {
        assert_eq!(
            landlock_line(Some(6)),
            ("ABI 6 (filesystem and TCP rules)".to_string(), true)
        );
        let (three, ok) = landlock_line(Some(3));
        assert!(ok && three.contains("no TCP rules"), "{three}");
        let (two, ok) = landlock_line(Some(2));
        assert!(!ok && two.contains("too old"), "{two}");
        let (none, ok) = landlock_line(None);
        assert!(!ok && none.starts_with("not available"), "{none}");
        assert!(seccomp_line(true).1);
        let (no, ok) = seccomp_line(false);
        assert!(!ok && no.starts_with("not supported on"), "{no}");
        let mut out = String::new();
        assert_eq!(verdict_line(&mut out, true), ExitCode::SUCCESS);
        assert_eq!(verdict_line(&mut out, false), ExitCode::from(1));
        assert_eq!(out, "ok: cants can run here\ncants cannot run here\n");
    }

    #[test]
    fn an_unknown_preset_is_named_as_such() {
        let mut out = String::new();
        print_preset(&mut out, "cobol");
        assert_eq!(
            out,
            "built by:     cant build, preset cobol (unknown to this cant)\n"
        );
    }

    #[test]
    fn without_namespaces_an_allow_list_runs_on_its_ports_or_canx_refuses() {
        let policy = cant_policy::Policy {
            network: true,
            net_allow: Some(vec![
                cant_manifest::net::HostPort::parse("example.com:443").expect("entry"),
            ]),
            ..cant_policy::Policy::default()
        };
        let failed = Err(cant_launch::netns::Failure {
            step: cant_launch::netns::Step::Unshare,
            errno: 1,
        });
        let mut said = Vec::new();
        let (env, after) = ports_only("web", &policy, Some(&failed), false, &mut |w| {
            said.push(w.to_string());
        })
        .expect("ports only");
        assert_eq!(env, vec![(netjoin::NETNS_ENV, netjoin::UNAVAILABLE.into())]);
        assert!(after.is_none());
        let [why] = said.as_slice() else {
            panic!("one warning: {said:?}");
        };
        assert!(why.contains("web"), "{why}");
        let Err(e) = ports_only("web", &policy, Some(&failed), true, &mut |_| {}) else {
            panic!("canx runs it with its ports only");
        };
        assert!(e.message.contains("--allow-ports-only"), "{}", e.message);
        assert!(e.message.starts_with(why.as_str()), "{}", e.message);
    }

    #[test]
    fn explain_lists_what_the_user_granted_right_after_the_arguments() {
        let ranks: Vec<u8> = [Origin::User, Origin::Manifest, Origin::Runtime]
            .iter()
            .map(origin_rank)
            .collect();
        assert_eq!(ranks, [1, 2, 7]);
    }
}
