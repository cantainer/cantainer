//! `cant import` end to end (docs/reference/import.md), offline through `--replay`: the npm
//! adapter and the planner are tested in cant-import; these check the command's output, files
//! and exit statuses. The network tests (`--ignored`) import from the registry for real.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CANT: &str = env!("CARGO_BIN_EXE_cant");
const MEMORY: &str = "npm://@modelcontextprotocol/server-memory@2.2.3";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// server-memory 2.2.3 as npm served it (cant-import's fixture).
fn memory_fixture() -> String {
    repo()
        .join("crates/cant-import/testdata/npm/server-memory-2.2.3")
        .display()
        .to_string()
}

/// The override cantainer/cans's server-memory recipe amounts to.
fn memory_override() -> String {
    repo()
        .join("crates/cant-import/testdata/plans/npm-mcp-server-memory-override/overrides.toml")
        .display()
        .to_string()
}

/// A package with a postinstall script.
fn scripts_fixture() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/testdata/import/scripts-1.0.0")
        .display()
        .to_string()
}

const FETCH: &str = "pypi://mcp-server-fetch==2026.12.25";

/// A PyPI release as PyPI served it (cant-import's fixtures).
fn pypi_fixture(name: &str) -> String {
    repo()
        .join("crates/cant-import/testdata/pypi")
        .join(name)
        .display()
        .to_string()
}

fn cant(dir: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(CANT);
    c.args(args)
        .current_dir(dir)
        .env_clear()
        .env("HOME", dir)
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C");
    if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
        c.env("LLVM_PROFILE_FILE", v);
    }
    c.output().expect("run cant")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit status")
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn a_plan_writes_nothing_and_its_status_is_the_exit_status() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let o = cant(
        tmp.path(),
        &["import", "--replay", &memory_fixture(), MEMORY],
    );
    let out = text(&o.stdout);
    assert_eq!(code(&o), 1, "{out}{}", text(&o.stderr));
    assert!(
        out.starts_with(&format!("{MEMORY}: needs review\n")),
        "{out}"
    );
    assert!(
        out.contains("  program: mcp-server-memory (dist/index.js), the only one\n"),
        "{out}"
    );
    assert!(
        out.contains("LICENSE_UNKNOWN: not an SPDX expression"),
        "{out}"
    );
    assert!(
        out.contains("rights: none (no override applies; the draft is deny-all)"),
        "{out}"
    );
    assert!(entries(tmp.path()).is_empty(), "nothing written");

    // With the reviewed override: ready.
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &memory_fixture(),
            "--overrides",
            &memory_override(),
            MEMORY,
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains(
        "rights: from the override reviewed in https://github.com/cantainer/cans/pull/34"
    ));
}

#[test]
fn json_goes_to_stdout_and_the_summary_to_stderr() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let args = ["import", "--json", "--replay", &memory_fixture(), MEMORY];
    let o = cant(tmp.path(), &args);
    assert_eq!(code(&o), 1);
    let plan: serde_json::Value = serde_json::from_slice(&o.stdout).expect("JSON on stdout");
    assert_eq!(plan["status"], "needs_review");
    assert_eq!(plan["package"], MEMORY);
    assert_eq!(plan["runtime"]["runtime"], "node@24.22.3");
    assert!(text(&o.stderr).contains("needs review"));
    // The same inputs, the same bytes.
    assert_eq!(cant(tmp.path(), &args).stdout, o.stdout);
}

#[test]
fn a_draft_is_written_only_when_asked_and_reviewed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fx = memory_fixture();
    let ov = memory_override();
    // Needs review: refused without --force.
    let o = cant(
        tmp.path(),
        &["import", "--replay", &fx, "-o", "mem", MEMORY],
    );
    assert_eq!(code(&o), 1);
    assert!(
        text(&o.stderr).contains("needs review: nothing written (--force writes the draft anyway)")
    );
    assert!(!tmp.path().join("mem").exists());
    // --force writes it, and the status is still the plan's.
    let o = cant(
        tmp.path(),
        &["import", "--replay", &fx, "-o", "mem", "--force", MEMORY],
    );
    assert_eq!(code(&o), 1, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("wrote mem/Canfile"));

    // Ready with the override; an existing Canfile is kept without --force.
    let ready = [
        "import",
        "--replay",
        &fx,
        "--overrides",
        &ov,
        "-o",
        "mem",
        MEMORY,
    ];
    let o = cant(tmp.path(), &ready);
    assert_eq!(code(&o), 125);
    assert!(text(&o.stderr).contains("mem/Canfile already exists (--force replaces it)"));
    let mut forced = ready.to_vec();
    forced.push("--force");
    let o = cant(tmp.path(), &forced);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    let canfile = std::fs::read_to_string(tmp.path().join("mem/Canfile")).expect("Canfile");
    assert!(
        canfile.contains("ensure_dirs = [\"~/.local/share/mcp-memory\"]"),
        "{canfile}"
    );
    // It is a Canfile cant build reads.
    let o = cant(tmp.path(), &["build", "--explain", "mem/Canfile"]);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("server-memory"));
}

#[test]
fn what_cant_be_imported_exits_3_and_writes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &scripts_fixture(),
            "npm://scripts@1.0.0",
        ],
    );
    assert_eq!(code(&o), 3, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("INSTALL_SCRIPTS_REQUIRED"));
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &scripts_fixture(),
            "-o",
            "x",
            "--force",
            "npm://scripts@1.0.0",
        ],
    );
    assert_eq!(code(&o), 3);
    assert!(text(&o.stderr).contains("can't be imported: nothing written"));
    assert!(entries(tmp.path()).is_empty());
}

#[test]
fn bad_input_is_a_usage_error_or_a_refusal() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for (args, status, why) in [
        (vec!["import", "prettier"], 2, "give a scheme"),
        (
            vec!["import", "npm://prettier@^3"],
            2,
            "not an exact version",
        ),
        (
            vec!["import", "--targets", "windows/amd64", "npm://prettier"],
            2,
            "not one of",
        ),
        (
            vec!["import", "--overrides", "missing.toml", "npm://prettier"],
            125,
            "missing.toml",
        ),
        (
            vec!["import", "--replay", "nowhere", "npm://prettier"],
            125,
            "index.json",
        ),
        (
            vec!["import", "--replay", "a", "--record", "b", "npm://prettier"],
            2,
            "cannot be used with",
        ),
        (
            vec!["import", "--lock", "--build", "npm://prettier"],
            2,
            "cannot be used with",
        ),
    ] {
        let o = cant(tmp.path(), &args);
        assert_eq!(code(&o), status, "{args:?}: {}", text(&o.stderr));
        assert!(
            text(&o.stderr).contains(why),
            "{args:?}: {}",
            text(&o.stderr)
        );
    }
    std::fs::write(tmp.path().join("bad.toml"), "[[override]]\nrun = \"x\"\n").expect("write");
    let o = cant(
        tmp.path(),
        &["import", "--overrides", "bad.toml", "npm://prettier"],
    );
    assert_eq!(code(&o), 125);
    assert!(
        text(&o.stderr).contains("unknown field `run`"),
        "{}",
        text(&o.stderr)
    );
    // A version the fixture doesn't have: an error of the import, not a plan.
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &memory_fixture(),
            "npm://@modelcontextprotocol/server-memory@9.9.9",
        ],
    );
    assert_eq!(code(&o), 125);
    assert!(
        text(&o.stderr).contains("not in the fixture's index"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn a_pypi_server_is_planned_and_drafted_with_its_reviewed_rights() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fx = pypi_fixture("mcp-server-fetch-2026.12.25");
    let o = cant(tmp.path(), &["import", "--replay", &fx, FETCH]);
    let out = text(&o.stdout);
    assert_eq!(code(&o), 0, "{out}{}", text(&o.stderr));
    for want in [
        "pypi://mcp-server-fetch==2026.12.25: ready for cant build --lock\n",
        "  program: mcp-server-fetch (mcp_server_fetch:main), the only one\n",
        "  runtime: python@3.13.18+20261124, the table's first that requires_python `>=3.11.5` allows\n",
        "  kind: stdio_mcp (declares mcp-name `io.github.modelcontextprotocol/server-fetch`)\n",
        "rights: none (no override applies; the draft is deny-all)",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
    // A spelling PyPI normalises is the same request.
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--json",
            "--replay",
            &fx,
            "pypi://MCP_Server.Fetch==2026.12.25",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    let plan: serde_json::Value = serde_json::from_slice(&o.stdout).expect("JSON on stdout");
    assert_eq!(plan["package"], FETCH);

    // With the override its recipe amounts to: the network, written to the Canfile.
    let ov = pypi_fixture("mcp-server-fetch.overrides.toml");
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &fx,
            "--overrides",
            &ov,
            "-o",
            "fetch",
            FETCH,
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains(
        "rights: from the override reviewed in https://github.com/cantainer/cans/pull/38"
    ));
    let canfile = std::fs::read_to_string(tmp.path().join("fetch/Canfile")).expect("Canfile");
    for want in [
        "pypi = \"mcp-server-fetch==2026.12.25\"",
        "run = \"mcp_server_fetch:main\"",
        "network = true",
        "mcp = true",
    ] {
        assert!(canfile.contains(want), "{want}: {canfile}");
    }
    let o = cant(tmp.path(), &["build", "--explain", "fetch/Canfile"]);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));

    // A plain CLI; a version that isn't one.
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &pypi_fixture("yamllint-1.38.0"),
            "pypi://yamllint==1.38.0",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("kind: cli (no mcp-name and no MCP SDK dependency)"));
    let o = cant(tmp.path(), &["import", "pypi://yamllint==1.*"]);
    assert_eq!(code(&o), 2);
    assert!(text(&o.stderr).contains("not an exact PEP 440 version"));
}

/// A synthetic GitHub release of `o/tool` v1.0.0: Linux programs in goreleaser's layout.
fn github_fixture() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/testdata/import/github-tool-1.0.0")
        .display()
        .to_string()
}

#[test]
fn a_release_is_planned_and_drafted_with_what_its_override_says() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fx = github_fixture();
    let linux = "linux/amd64,linux/arm64";
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &fx,
            "--targets",
            linux,
            "github://o/tool@v1.0.0",
        ],
    );
    let out = text(&o.stdout);
    assert_eq!(code(&o), 0, "{out}{}", text(&o.stderr));
    for want in [
        "github://o/tool@v1.0.0: ready for cant build --lock\n",
        "  program: tool (tool), the only one\n",
        "  runtime: binary, a native program from the release's assets\n",
        "  kind: cli (a release doesn't say; a reviewed override can (mcp = true))\n",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
    // A reviewed override: an MCP server, started with `stdio`.
    let ov = tmp.path().join("overrides.toml");
    std::fs::write(
        &ov,
        "[[override]]\npackage = \"github://o/tool\"\nversions = \"v1.0.0\"\ntargets = [\"linux/amd64\", \"linux/arm64\"]\nprogram_args = [\"stdio\"]\nmcp = true\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n",
    )
    .expect("write");
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--replay",
            &fx,
            "--targets",
            linux,
            "--overrides",
            "overrides.toml",
            "-o",
            "tool",
            "github://o/tool@v1.0.0",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("kind: stdio_mcp (the override reviewed in"));
    let canfile = std::fs::read_to_string(tmp.path().join("tool/Canfile")).expect("Canfile");
    for want in [
        "runtime = \"binary\"",
        "url = \"https://github.com/o/tool/releases/download/v{version}/tool_Linux_{arch}.tar.gz\"",
        "args = [\"stdio\"]",
        "spdx = \"MIT\"",
        "amd64 = \"x86_64\"",
        "mcp = true",
    ] {
        assert!(canfile.contains(want), "{want}: {canfile}");
    }
    let o = cant(tmp.path(), &["build", "--explain", "tool/Canfile"]);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    // With macOS among the targets, there's no asset for it: the plan covers Linux.
    let o = cant(
        tmp.path(),
        &["import", "--replay", &fx, "github://o/tool@v1.0.0"],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("targets: linux/amd64, linux/arm64\n"));
}

/// Needs the network: gh, from its wrapped archives, imported, built and run.
#[test]
#[ignore = "needs the network"]
fn gh_is_imported_built_and_run() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let o = cant(
        tmp.path(),
        &["import", "--build", "-o", "gh", "github://cli/cli@v2.108.0"],
    );
    assert_eq!(code(&o), 0, "{}{}", text(&o.stdout), text(&o.stderr));
    let canfile = std::fs::read_to_string(tmp.path().join("gh/Canfile")).expect("Canfile");
    assert!(canfile.contains("strip_top_dir = true") && canfile.contains("run = \"bin/gh\""));
    let o = cant(tmp.path(), &["run", "./gh/gh.can", "--version"]);
    assert!(
        text(&o.stdout).starts_with("gh version 2.108.0"),
        "{}",
        text(&o.stderr)
    );
    // A repository that isn't there: an error, not a plan.
    let o = cant(
        tmp.path(),
        &["import", "github://cantainer/no-such-repository-15-6"],
    );
    assert_eq!(code(&o), 125);
    assert!(text(&o.stderr).contains("404"), "{}", text(&o.stderr));
}

/// Needs the network: github-mcp-server v2.4.2 with the override its cans recipe amounts to,
/// planned ready and locked.
#[test]
#[ignore = "needs the network"]
fn github_mcp_server_is_imported_and_locked() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ov = repo()
        .join("crates/cant-import/testdata/plans/github-mcp-override/overrides.toml")
        .display()
        .to_string();
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--overrides",
            &ov,
            "--lock",
            "github://github/github-mcp-server@v2.4.2",
        ],
    );
    assert_eq!(code(&o), 0, "{}{}", text(&o.stdout), text(&o.stderr));
    assert!(text(&o.stdout).contains("locked github-mcp-server/Canfile"));
    assert!(text(&o.stdout).contains("kind: stdio_mcp"));
}

/// Needs the network: records yamllint from PyPI, replays it offline to the same plan, then
/// imports, locks and builds it, and runs the can.
#[test]
#[ignore = "needs the network"]
fn yamllint_is_imported_built_and_run() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let args = |extra: &[&'static str]| {
        let mut v = vec!["import", "--json"];
        v.extend_from_slice(extra);
        v.push("pypi://yamllint==1.38.0");
        v
    };
    let live = cant(tmp.path(), &args(&["--record", "rec"]));
    assert_eq!(code(&live), 0, "{}", text(&live.stderr));
    let replayed = cant(tmp.path(), &args(&["--replay", "rec"]));
    assert_eq!(
        replayed.stdout, live.stdout,
        "a recording replays to the same plan"
    );

    let o = cant(
        tmp.path(),
        &["import", "--build", "-o", "out", "pypi://yamllint==1.38.0"],
    );
    assert_eq!(code(&o), 0, "{}{}", text(&o.stdout), text(&o.stderr));
    let o = cant(tmp.path(), &["run", "./out/yamllint.can", "--version"]);
    assert_eq!(
        text(&o.stdout).trim(),
        "yamllint 1.38.0",
        "{}",
        text(&o.stderr)
    );

    // A project that isn't there: an error, not a plan.
    let o = cant(
        tmp.path(),
        &["import", "pypi://cantainer-no-such-project-15-5"],
    );
    assert_eq!(code(&o), 125);
    assert!(text(&o.stderr).contains("404"), "{}", text(&o.stderr));
}

/// Needs the network: today's mcp-server-fetch (PyPI's latest), with its reviewed rights,
/// planned and locked.
#[test]
#[ignore = "needs the network"]
fn mcp_server_fetch_is_imported_and_locked() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ov = pypi_fixture("mcp-server-fetch.overrides.toml");
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--overrides",
            &ov,
            "--lock",
            "pypi://mcp-server-fetch",
        ],
    );
    assert_eq!(code(&o), 0, "{}{}", text(&o.stdout), text(&o.stderr));
    assert!(text(&o.stdout).contains("locked mcp-server-fetch/Canfile"));
}

/// Needs the network: records prettier from the registry, replays it offline to the same plan,
/// then imports, locks and builds it, and runs the can.
#[test]
#[ignore = "needs the network"]
fn prettier_is_imported_built_and_run() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let live = cant(
        tmp.path(),
        &[
            "import",
            "--json",
            "--record",
            "rec",
            "npm://prettier@3.10.3",
        ],
    );
    assert_eq!(code(&live), 0, "{}", text(&live.stderr));
    let replayed = cant(
        tmp.path(),
        &[
            "import",
            "--json",
            "--replay",
            "rec",
            "npm://prettier@3.10.3",
        ],
    );
    assert_eq!(
        replayed.stdout, live.stdout,
        "a recording replays to the same plan"
    );

    // Unversioned: `latest` picks an exact version.
    let o = cant(tmp.path(), &["import", "--json", "npm://prettier"]);
    let plan: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    let version = plan["inputs"]["version"].as_str().expect("version");
    assert!(version.split('.').count() == 3, "{version}");

    let o = cant(tmp.path(), &["import", "--build", "npm://prettier@3.10.3"]);
    assert_eq!(code(&o), 0, "{}{}", text(&o.stdout), text(&o.stderr));
    let o = cant(tmp.path(), &["run", "./prettier/prettier.can", "--version"]);
    assert_eq!(text(&o.stdout).trim(), "3.10.3", "{}", text(&o.stderr));

    // A package that isn't there: an error, not a plan.
    let o = cant(
        tmp.path(),
        &["import", "npm://@cantainer/no-such-package-15-4"],
    );
    assert_eq!(code(&o), 125);
    assert!(text(&o.stderr).contains("404"), "{}", text(&o.stderr));
}

/// Needs the network: today's server-memory, planned and locked.
#[test]
#[ignore = "needs the network"]
fn server_memory_is_imported_and_locked() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let o = cant(
        tmp.path(),
        &[
            "import",
            "--overrides",
            &memory_override(),
            "--lock",
            "npm://@modelcontextprotocol/server-memory@2.2.4",
        ],
    );
    assert_eq!(code(&o), 0, "{}{}", text(&o.stdout), text(&o.stderr));
    assert!(text(&o.stdout).contains("locked server-memory/Canfile"));
}

/// Needs the network: tsx depends on esbuild, whose install script never runs in a can, so
/// its import locks and then needs review (`DEPENDENCY_INSTALL_SCRIPT`, ruleset 5).
#[test]
#[ignore = "needs the network"]
fn a_dependency_with_an_install_script_needs_review_at_lock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let o = cant(
        tmp.path(),
        &["import", "--lock", "-o", "tsx", "npm://tsx@4.23.16"],
    );
    let out = text(&o.stdout);
    assert_eq!(code(&o), 1, "{out}{}", text(&o.stderr));
    assert!(
        out.contains("needs review: DEPENDENCY_INSTALL_SCRIPT: esbuild@"),
        "{out}"
    );
    let canfile = std::fs::read_to_string(tmp.path().join("tsx/Canfile")).expect("Canfile");
    assert!(canfile.contains("hasInstallScript = true"), "{canfile}");
}
