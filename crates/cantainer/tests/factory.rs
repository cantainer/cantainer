//! `cant factory` end to end (hidden; design/CAN-FACTORY-OPS.md), offline: discovery from a
//! recorded MCP Registry page and a backlog file, reconciling with a recipes directory, a batch
//! planned from a recorded package, the report. The queue's rules are tested in cant-import.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CANT: &str = env!("CARGO_BIN_EXE_cant");
const REGISTRY: &str = "https://registry.modelcontextprotocol.io/v0.1/servers";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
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

fn ok(o: &Output) -> String {
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}{}",
        text(&o.stdout),
        text(&o.stderr)
    );
    text(&o.stdout)
}

/// A recorded registry of one page: the fetch server (PyPI), a server not in any fixture
/// (npm), a remote-only one and an OCI one.
fn registry(dir: &Path) {
    let page = serde_json::json!({"servers": [
        {"server": {"name": "io.github.modelcontextprotocol/server-fetch", "version": "2026.12.25",
          "repository": {"url": "https://github.com/modelcontextprotocol/servers", "source": "github"},
          "packages": [{"registryType": "pypi", "identifier": "mcp-server-fetch",
            "version": "2026.12.25", "transport": {"type": "stdio"},
            "environmentVariables": [{"name": "FETCH_USER_AGENT"}]}]}},
        {"server": {"name": "io.github.o/elsewhere", "version": "1.0.0",
          "repository": {"url": "https://github.com/o/elsewhere", "source": "github"},
          "packages": [{"registryType": "npm", "identifier": "elsewhere", "version": "1.0.0",
            "transport": {"type": "stdio"}}]}},
        {"server": {"name": "com.example/remote", "version": "1",
          "remotes": [{"type": "streamable-http", "url": "https://example.com/mcp"}]}},
        {"server": {"name": "io.github.o/image", "version": "1",
          "packages": [{"registryType": "oci", "identifier": "ghcr.io/o/image"}]}}
    ], "metadata": {"count": 4}});
    let bytes = serde_json::to_vec(&page).expect("json");
    let h = sha256_hex(&bytes);
    std::fs::create_dir_all(dir.join("documents")).expect("mkdir");
    std::fs::write(dir.join("documents").join(&h), &bytes).expect("doc");
    let index: BTreeMap<String, String> =
        [(format!("{REGISTRY}?limit=100&version=latest"), h)].into();
    std::fs::write(
        dir.join("index.json"),
        serde_json::to_vec(&index).expect("json"),
    )
    .expect("index");
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[test]
fn candidates_are_discovered_reconciled_planned_and_reported() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = tmp.path();
    registry(&t.join("reg"));
    std::fs::write(
        t.join("backlog.json"),
        serde_json::json!({"schema_version": 1, "items": [
            {"id": "github:modelcontextprotocol/servers#src/fetch", "rank": 2, "priority": "P0",
             "package_candidate": {"registry": "pypi", "identifier": "mcp-server-fetch"},
             "packaging_route": "Python", "source_repo": "modelcontextprotocol/servers",
             "source_path": "src/fetch"},
            {"id": "github:o/src", "rank": 9, "priority": "P3", "package_candidate": null,
             "packaging_route": "Python source", "source_repo": "o/src", "source_path": null}
        ]})
        .to_string(),
    )
    .expect("backlog");
    // A recipe of the yamllint the queue doesn't know, and one that isn't a package's.
    for (name, build) in [
        (
            "yamllint",
            "runtime = \"python@3.13.18+20261124\"\npypi = \"yamllint==1.0.0\"\nrun = \"yamllint.cli:run\"",
        ),
        (
            "tool",
            "runtime = \"binary\"\nurl = \"https://example.com/t_{arch}.tgz\"\narch = { amd64 = \"x86_64\" }\nrun = \"t\"",
        ),
    ] {
        std::fs::create_dir_all(t.join("recipes").join(name)).expect("mkdir");
        std::fs::write(
            t.join("recipes").join(name).join("Canfile"),
            format!("canfile_version = 0\nname = \"{name}\"\nversion = \"1.0.0\"\ndescription = \"x\"\n\n[build]\n{build}\n\n[capabilities]\nnetwork = false\n"),
        )
        .expect("recipe");
    }
    std::fs::create_dir_all(t.join("recipes/not-a-recipe")).expect("a directory without one");

    let out = ok(&cant(
        t,
        &[
            "factory",
            "discover",
            "--source",
            "mcp-registry",
            "--replay",
            "reg",
            "--started",
            "2026-12-28T00:00:00Z",
            "-o",
            "registry.json",
        ],
    ));
    assert_eq!(out, "mcp-registry: 2 candidates, 2 left out\n");
    let out = ok(&cant(
        t,
        &[
            "factory",
            "discover",
            "--source",
            "backlog",
            "--backlog",
            "backlog.json",
            "-o",
            "backlog.json.out",
        ],
    ));
    assert_eq!(out, "backlog: 2 candidates, 0 left out\n");
    let reconcile = [
        "factory",
        "reconcile",
        "--queue",
        "queue.json",
        "--discovery",
        "registry.json",
        "--discovery",
        "backlog.json.out",
        "--recipes",
        "recipes",
    ];
    assert_eq!(ok(&cant(t, &reconcile)), "queue.json: 3 items\n");
    let first = std::fs::read(t.join("queue.json")).expect("queue");
    ok(&cant(t, &reconcile));
    assert_eq!(
        std::fs::read(t.join("queue.json")).expect("queue"),
        first,
        "idempotent"
    );
    let queue = text(&first);
    assert!(
        queue.contains("\"candidate_id\": \"pypi://mcp-server-fetch\""),
        "{queue}"
    );
    assert!(queue.contains("\"state\": \"discovered\""), "{queue}");

    // The batch: fetch first (P0), planned from its recording; the npm one isn't in it, so
    // it's retried later.
    let fx = repo()
        .join("crates/cant-import/testdata/pypi/mcp-server-fetch-2026.12.25")
        .display()
        .to_string();
    let run = [
        "factory",
        "run",
        "--queue",
        "queue.json",
        "--today",
        "2026-12-28",
        "--replay",
        &fx,
    ];
    let out = ok(&cant(t, &run));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(
        lines[0].starts_with("pypi://mcp-server-fetch: review_required"),
        "{out}"
    );
    assert!(
        lines[1].starts_with("npm://elsewhere: retry_scheduled ("),
        "{out}"
    );
    let queue = text(&std::fs::read(t.join("queue.json")).expect("queue"));
    assert!(
        queue.contains("\"RIGHTS_NEED_REVIEW\""),
        "the registry's env names: {queue}"
    );
    assert!(
        queue.contains("\"next_attempt\": \"2026-12-30\""),
        "{queue}"
    );
    assert_eq!(ok(&cant(t, &run)), "nothing to plan\n");

    let report = ok(&cant(
        t,
        &[
            "factory",
            "report",
            "--queue",
            "queue.json",
            "--today",
            "2026-12-30",
        ],
    ));
    for want in [
        "## Can Factory queue: 3 items",
        "| review_required | 1 |",
        "**mcp-registry:** 2 candidates; left out: registry_type:oci 1, remote_only 1",
        "**Next 1:** `npm://elsewhere`",
        "**RIGHTS_NEED_REVIEW** (1): `pypi://mcp-server-fetch`",
    ] {
        assert!(report.contains(want), "{want}: {report}");
    }
}

#[test]
fn bad_input_is_a_usage_error_or_an_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = tmp.path();
    std::fs::write(t.join("bad.json"), "{\"schema_version\": 9}").expect("write");
    std::fs::write(t.join("Canfile-dir"), "").expect("write");
    for (args, code, why) in [
        (
            vec!["factory", "discover", "--source", "npm", "-o", "x"],
            2,
            "`mcp-registry` or `backlog`",
        ),
        (
            vec!["factory", "discover", "--source", "backlog", "-o", "x"],
            2,
            "needs --backlog",
        ),
        (
            vec!["factory", "discover", "--source", "mcp-registry", "-o", "x"],
            2,
            "needs --started",
        ),
        (
            vec![
                "factory",
                "discover",
                "--source",
                "backlog",
                "--backlog",
                "missing.json",
                "-o",
                "x",
            ],
            125,
            "missing.json",
        ),
        (
            vec![
                "factory",
                "discover",
                "--source",
                "backlog",
                "--backlog",
                "bad.json",
                "-o",
                "x",
            ],
            125,
            "schema_version 1",
        ),
        (
            vec![
                "factory",
                "discover",
                "--source",
                "mcp-registry",
                "--started",
                "x",
                "--replay",
                "nowhere",
                "-o",
                "x",
            ],
            125,
            "index.json",
        ),
        (
            vec![
                "factory",
                "reconcile",
                "--queue",
                "bad.json",
                "--discovery",
                "bad.json",
            ],
            125,
            "bad.json",
        ),
        (
            vec![
                "factory",
                "reconcile",
                "--queue",
                "q.json",
                "--discovery",
                "missing.json",
            ],
            125,
            "missing.json",
        ),
        (
            vec![
                "factory",
                "run",
                "--queue",
                "q.json",
                "--today",
                "2026-12-28",
                "--limit",
                "6",
            ],
            2,
            "--limit: 1 to 5",
        ),
        (
            vec!["factory", "run", "--queue", "q.json", "--today", "tomorrow"],
            2,
            "YYYY-MM-DD",
        ),
        (
            vec![
                "factory",
                "run",
                "--queue",
                "q.json",
                "--today",
                "2026-12-28",
                "--targets",
                "windows/amd64",
            ],
            2,
            "not one of",
        ),
        (
            vec![
                "factory",
                "run",
                "--queue",
                "q.json",
                "--today",
                "2026-12-28",
                "--overrides",
                "missing.toml",
            ],
            125,
            "missing.toml",
        ),
        (
            vec!["factory", "report", "--queue", "q.json", "--today", "x"],
            2,
            "YYYY-MM-DD",
        ),
    ] {
        let o = cant(t, &args);
        assert_eq!(o.status.code(), Some(code), "{args:?}: {}", text(&o.stderr));
        assert!(
            text(&o.stderr).contains(why),
            "{args:?}: {}",
            text(&o.stderr)
        );
    }
    // A recipes directory with a broken Canfile.
    std::fs::write(
        t.join("d.json"),
        "{\"source\": \"backlog\", \"candidates\": []}",
    )
    .expect("write");
    std::fs::create_dir_all(t.join("recipes/broken")).expect("mkdir");
    std::fs::write(t.join("recipes/broken/Canfile"), "nope").expect("write");
    let o = cant(
        t,
        &[
            "factory",
            "reconcile",
            "--queue",
            "q.json",
            "--discovery",
            "d.json",
            "--recipes",
            "recipes",
        ],
    );
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("recipes/broken/Canfile"),
        "{}",
        text(&o.stderr)
    );
    // An empty queue reports, and the command isn't in the help.
    let out = ok(&cant(
        t,
        &[
            "factory",
            "report",
            "--queue",
            "none.json",
            "--today",
            "2026-12-28",
        ],
    ));
    assert!(out.contains("0 items"), "{out}");
    let help = ok(&cant(t, &["--help"]));
    assert!(!help.contains("factory"), "{help}");
}

/// A queue of two ready new packages: yamllint (its recording plans it) and one no recording
/// has, which a draft leaves ready for the next run.
fn ready_queue(t: &Path) {
    let item = |id: &str, version: &str| {
        serde_json::json!({"candidate_id": id, "version": version, "source_refs": ["backlog:x"],
            "priority": "P1", "state": "ready", "planned_version": version})
    };
    let q = serde_json::json!({"schema_version": 1, "items": [
        item("npm://@o/elsewhere", "1.0.0"), item("pypi://yamllint", "1.38.0")]});
    std::fs::write(t.join("queue.json"), q.to_string()).expect("queue");
}

/// `text` locked as `cant build --lock` would leave it (the inputs only).
fn locked(text: &str) -> String {
    use cant_build::canfile;
    let r = canfile::parse(text, canfile::Options::default()).expect("canfile");
    let lock = canfile::Lock {
        inputs: canfile::inputs(&r.canfile, &r.runtime, &r.source),
        ..canfile::Lock::default()
    };
    canfile::with_lock(text, &lock).expect("lock")
}

#[test]
fn new_packages_are_drafted_checked_and_synced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = tmp.path();
    ready_queue(t);
    std::fs::create_dir_all(t.join("recipes")).expect("recipes");
    let fx = repo()
        .join("crates/cant-import/testdata/pypi/yamllint-1.38.0")
        .display()
        .to_string();
    let draft = [
        "factory",
        "draft",
        "--queue",
        "queue.json",
        "--out",
        "drafts",
        "--recipes",
        "recipes",
        "--replay",
        &fx,
        "--no-lock",
    ];
    let out = ok(&cant(t, &draft));
    assert!(out.contains("pypi://yamllint: testing"), "{out}");
    assert!(out.contains("npm://@o/elsewhere: ready ("), "{out}");
    let canfile = text(&std::fs::read(t.join("drafts/yamllint/Canfile")).expect("Canfile"));
    assert!(
        canfile.starts_with("# Drafted by the Can Factory: `cant import pypi://yamllint==1.38.0`"),
        "{canfile}"
    );
    assert!(canfile.contains("name = \"yamllint\""), "{canfile}");
    let body = text(&std::fs::read(t.join("drafts/yamllint/pr.md")).expect("pr.md"));
    for want in [
        "Drafted by the Can Factory from `pypi://yamllint==1.38.0`",
        "### The plan",
        "No override applies: the draft grants nothing beyond what its preset adds",
        "### The label",
        "receive the variable HOME  (the python preset: os.path.expanduser",
        "`recipes/yamllint/accepted-rights.toml` names it",
        "**Network: none.**",
        "`built` at most: the draft has no `[test]`",
        "- [ ] The license, read from the package",
    ] {
        assert!(body.contains(want), "{want}: {body}");
    }
    assert_eq!(
        text(&std::fs::read(t.join("drafts/yamllint/title.txt")).expect("title")),
        "yamllint: pypi://yamllint==1.38.0 (Can Factory)\n"
    );
    let queue = text(&std::fs::read(t.join("queue.json")).expect("queue"));
    assert!(queue.contains("\"draft\": \"yamllint\""), "{queue}");

    // Unlocked: refused. Locked: the name is listed.
    let check = ["factory", "check-draft", "drafts"];
    let o = cant(t, &check);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("yamllint/Canfile: not locked"),
        "{}",
        text(&o.stderr)
    );
    std::fs::write(t.join("drafts/yamllint/Canfile"), locked(&canfile)).expect("lock");
    assert_eq!(ok(&cant(t, &check)), "yamllint\n");
    for (what, broken) in [
        ("holds", "drafts/yamllint/extra"),
        ("not a draft", "drafts/Not_A_Name"),
    ] {
        let p = t.join(broken);
        std::fs::write(&p, "x").expect("write");
        let o = cant(t, &check);
        assert!(
            text(&o.stderr).contains(what),
            "{what}: {}",
            text(&o.stderr)
        );
        std::fs::remove_file(&p).expect("rm");
    }
    // An update's pruned license exceptions: allowed, and TOML.
    let exceptions = t.join("drafts/yamllint/license-exceptions.toml");
    std::fs::write(&exceptions, "# kept\n[[exception]]\npackage = \"p\"\n").expect("exceptions");
    assert_eq!(ok(&cant(t, &check)), "yamllint\n");
    std::fs::write(&exceptions, "[[exception]\n").expect("broken");
    assert!(text(&cant(t, &check).stderr).contains("yamllint/license-exceptions.toml: "));
    std::fs::remove_file(&exceptions).expect("rm");
    std::fs::write(t.join("drafts/yamllint/title.txt"), "a\nb\n").expect("title");
    assert!(text(&cant(t, &check).stderr).contains("title.txt: one line"));
    std::fs::write(t.join("drafts/yamllint/title.txt"), "").expect("title");
    assert!(text(&cant(t, &check).stderr).contains("title.txt: not a file of 1 to 200 bytes"));
    std::fs::write(t.join("drafts/yamllint/title.txt"), "t\n").expect("title");
    let renamed = canfile.replace("name = \"yamllint\"", "name = \"other\"");
    std::fs::write(t.join("drafts/yamllint/Canfile"), locked(&renamed)).expect("rename");
    assert!(text(&cant(t, &check).stderr).contains("is named `other`"));

    // A check before its pull request failed (on a copy of the queue): held, its draft
    // removed, and not held twice.
    std::fs::copy(t.join("queue.json"), t.join("held.json")).expect("copy");
    std::fs::create_dir_all(t.join("held/yamllint")).expect("held");
    std::fs::write(t.join("held/yamllint/Canfile"), "x").expect("draft");
    let hold = |name: &str| {
        cant(
            t,
            &[
                "factory",
                "hold",
                "--queue",
                "held.json",
                "--out",
                "held",
                name,
                "--check",
                "start-up",
                "--detail",
                "exited (1)",
            ],
        )
    };
    assert_eq!(
        ok(&hold("yamllint")),
        "pypi://yamllint: review_required (precheck_failed: start-up)\n"
    );
    assert!(!t.join("held/yamllint").exists());
    assert!(
        text(&std::fs::read(t.join("held.json")).expect("held"))
            .contains("\"note\": \"precheck_failed: start-up: exited (1)\"")
    );
    let again = hold("yamllint");
    assert!(
        text(&again.stderr).contains("no draft `yamllint` waits for its pull request"),
        "{}",
        text(&again.stderr)
    );
    assert_eq!(hold("Not/A/Name").status.code(), Some(2));

    // Its pull request: checks running, then every one passed with a tool call in its test.
    let prs = |checks: serde_json::Value| {
        serde_json::json!([
            {"number": 7, "headRefName": "factory/recipe/yamllint", "state": "OPEN",
             "statusCheckRollup": checks},
            {"number": 3, "headRefName": "bump-base", "state": "MERGED", "statusCheckRollup": []}
        ])
        .to_string()
    };
    let sync = [
        "factory",
        "sync",
        "--queue",
        "queue.json",
        "--prs",
        "prs.json",
        "--canfiles",
        "heads",
    ];
    std::fs::write(
        t.join("prs.json"),
        prs(serde_json::json!([
            {"__typename": "CheckRun", "name": "can (yamllint) / build (amd64)", "status": "COMPLETED", "conclusion": "SUCCESS"},
            {"__typename": "CheckRun", "name": "test (yamllint, amd64)", "status": "IN_PROGRESS", "conclusion": ""},
            {"__typename": "StatusContext", "context": "cla", "state": "PENDING"}
        ])),
    )
    .expect("prs");
    assert_eq!(ok(&cant(t, &sync)), "queue.json: 1 factory pull requests\n");
    assert!(
        text(&std::fs::read(t.join("queue.json")).expect("q")).contains("\"level\": \"built\"")
    );
    std::fs::create_dir_all(t.join("heads")).expect("heads");
    std::fs::write(
        t.join("heads/yamllint.Canfile"),
        format!("{canfile}\n[test]\nmcp = true\n\n[[test.call]]\ntool = \"x\"\n"),
    )
    .expect("head");
    std::fs::write(
        t.join("prs.json"),
        prs(serde_json::json!([
            {"name": "can (yamllint) / build (amd64)", "status": "COMPLETED", "conclusion": "SUCCESS"},
            {"name": "test (yamllint, amd64)", "status": "COMPLETED", "conclusion": "SKIPPED"},
            {"context": "cla", "state": "SUCCESS"}
        ])),
    )
    .expect("prs");
    ok(&cant(t, &sync));
    let queue = text(&std::fs::read(t.join("queue.json")).expect("q"));
    assert!(queue.contains("\"state\": \"qualified\""), "{queue}");
    let report = ok(&cant(
        t,
        &[
            "factory",
            "report",
            "--queue",
            "queue.json",
            "--today",
            "2026-12-28",
        ],
    ));
    assert!(
        report.contains("| #7 | `pypi://yamllint` | qualified | qualified | - |"),
        "{report}"
    );
    // A failed check and a status that errored.
    std::fs::write(
        t.join("prs.json"),
        prs(serde_json::json!([
            {"name": "test (yamllint, arm64)", "status": "COMPLETED", "conclusion": "CANCELLED"},
            {"context": "cla", "state": "ERROR"}
        ])),
    )
    .expect("prs");
    ok(&cant(t, &sync));
    let queue = text(&std::fs::read(t.join("queue.json")).expect("q"));
    assert!(queue.contains("\"test (yamllint, arm64)\""), "{queue}");
    assert!(queue.contains("checks_failed: #7"), "{queue}");

    // A name another recipe has.
    ready_queue(t);
    std::fs::create_dir_all(t.join("recipes/yamllint")).expect("taken");
    let out = ok(&cant(t, &draft));
    assert!(
        out.contains("pypi://yamllint: review_required (name_taken"),
        "{out}"
    );
}

#[test]
fn draft_and_sync_refuse_bad_input() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = tmp.path();
    ready_queue(t);
    for (args, code, want) in [
        (
            vec![
                "factory",
                "draft",
                "--queue",
                "queue.json",
                "--out",
                "d",
                "--recipes",
                "r",
                "--limit",
                "9",
            ],
            2,
            "--limit: 1 to 5",
        ),
        (
            vec![
                "factory",
                "sync",
                "--queue",
                "queue.json",
                "--prs",
                "prs.json",
            ],
            125,
            "prs.json",
        ),
        (vec!["factory", "check-draft", "nowhere"], 125, "nowhere"),
    ] {
        let o = cant(t, &args);
        assert_eq!(o.status.code(), Some(code), "{args:?}: {}", text(&o.stderr));
        assert!(
            text(&o.stderr).contains(want),
            "{args:?}: {}",
            text(&o.stderr)
        );
    }
    std::fs::write(
        t.join("prs.json"),
        r#"[{"number": 1, "headRefName": "x", "state": "DRAFT"}]"#,
    )
    .expect("prs");
    let o = cant(
        t,
        &[
            "factory",
            "sync",
            "--queue",
            "queue.json",
            "--prs",
            "prs.json",
        ],
    );
    assert!(
        text(&o.stderr).contains("#1: state `DRAFT`"),
        "{}",
        text(&o.stderr)
    );
    // A broken overrides file, discovery, queue path or drafts directory.
    std::fs::write(t.join("bad.toml"), "[[override]]\nnope = 1\n").expect("toml");
    std::fs::write(t.join("bad.json"), "{").expect("json");
    std::fs::create_dir_all(t.join("adir")).expect("dir");
    std::fs::write(t.join("afile"), "x").expect("file");
    for (args, want) in [
        (
            vec![
                "factory",
                "run",
                "--queue",
                "queue.json",
                "--today",
                "2026-12-28",
                "--overrides",
                "bad.toml",
            ],
            "bad.toml",
        ),
        (
            vec![
                "factory",
                "reconcile",
                "--queue",
                "queue.json",
                "--discovery",
                "bad.json",
            ],
            "bad.json",
        ),
        (
            vec![
                "factory",
                "report",
                "--queue",
                "adir",
                "--today",
                "2026-12-28",
            ],
            "adir",
        ),
        (
            vec![
                "factory",
                "draft",
                "--queue",
                "queue.json",
                "--out",
                "afile/d",
                "--recipes",
                "r",
            ],
            "afile/d",
        ),
    ] {
        let o = cant(t, &args);
        assert_eq!(o.status.code(), Some(125), "{args:?}: {}", text(&o.stderr));
        assert!(
            text(&o.stderr).contains(want),
            "{args:?}: {}",
            text(&o.stderr)
        );
    }
    // Reconciling without recipes, and pull requests closed and merged.
    std::fs::write(
        t.join("d.json"),
        r#"{"source": "backlog", "candidates": []}"#,
    )
    .expect("d");
    ok(&cant(
        t,
        &[
            "factory",
            "reconcile",
            "--queue",
            "queue.json",
            "--discovery",
            "d.json",
        ],
    ));
    std::fs::write(
        t.join("prs.json"),
        r#"[{"number": 1, "headRefName": "factory/recipe/a", "state": "CLOSED"},
            {"number": 2, "headRefName": "factory/recipe/b", "state": "MERGED"}]"#,
    )
    .expect("prs");
    assert_eq!(
        ok(&cant(
            t,
            &[
                "factory",
                "sync",
                "--queue",
                "queue.json",
                "--prs",
                "prs.json"
            ]
        )),
        "queue.json: 2 factory pull requests\n"
    );
    // Nothing ready: nothing to draft.
    std::fs::write(
        t.join("queue.json"),
        r#"{"schema_version": 1, "items": []}"#,
    )
    .expect("q");
    let o = cant(
        t,
        &[
            "factory",
            "draft",
            "--queue",
            "queue.json",
            "--out",
            "d",
            "--recipes",
            "r",
        ],
    );
    assert_eq!(text(&o.stdout), "nothing to draft\n");
}

/// Needs the network: yamllint drafted and locked live (pip in a cant), so its draft passes
/// `check-draft`; the package no registry has stays ready for the next run.
#[test]
#[ignore = "needs the network"]
fn a_draft_is_locked_live() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = tmp.path();
    ready_queue(t);
    std::fs::create_dir_all(t.join("recipes")).expect("recipes");
    let mut c = Command::new(CANT);
    c.args([
        "factory",
        "draft",
        "--queue",
        "queue.json",
        "--out",
        "drafts",
        "--recipes",
        "recipes",
    ])
    .current_dir(t);
    if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
        c.env("LLVM_PROFILE_FILE", v);
    }
    let out = ok(&c.output().expect("run cant"));
    assert!(out.contains("pypi://yamllint: testing"), "{out}");
    assert_eq!(
        ok(&cant(t, &["factory", "check-draft", "drafts"])),
        "yamllint\n"
    );
    assert!(out.contains("npm://@o/elsewhere: ready ("), "{out}");
}

#[test]
fn published_cans_are_advised_quarantined_and_measured() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = tmp.path();
    std::fs::write(
        t.join("backlog.json"),
        serde_json::json!({"schema_version": 1, "items": [
            {"id": "github:adrienverge/yamllint", "rank": 1, "priority": "P0",
             "package_candidate": {"registry": "pypi", "identifier": "yamllint"},
             "packaging_route": "Python", "source_repo": "adrienverge/yamllint",
             "source_path": null}
        ]})
        .to_string(),
    )
    .expect("backlog");
    std::fs::create_dir_all(t.join("recipes/yamllint")).expect("mkdir");
    std::fs::write(
        t.join("recipes/yamllint/Canfile"),
        "canfile_version = 0\nname = \"yamllint\"\nversion = \"1.0.0\"\ndescription = \"x\"\n\n[build]\nruntime = \"python@3.13.18+20261124\"\npypi = \"yamllint==1.0.0\"\nrun = \"yamllint.cli:run\"\n\n[capabilities]\nnetwork = false\n",
    )
    .expect("recipe");
    ok(&cant(
        t,
        &[
            "factory",
            "discover",
            "--source",
            "backlog",
            "--backlog",
            "backlog.json",
            "-o",
            "d.json",
        ],
    ));
    std::fs::write(
        t.join("quarantine.toml"),
        "[[can]]\nname = \"yamllint\"\nversions = [\"1.0.0\"]\nreason = \"CVE-1, no fix\"\nsince = \"2026-12-29\"\n",
    )
    .expect("quarantine");
    let reconcile = |extra: &[&str]| {
        let mut a = vec![
            "factory",
            "reconcile",
            "--queue",
            "queue.json",
            "--discovery",
            "d.json",
            "--recipes",
            "recipes",
        ];
        a.extend_from_slice(extra);
        cant(t, &a)
    };
    ok(&reconcile(&["--quarantine", "quarantine.toml"]));
    let queue = text(&std::fs::read(t.join("queue.json")).expect("queue"));
    assert!(queue.contains("\"state\": \"quarantined\""), "{queue}");

    std::fs::write(
        t.join("osv.json"),
        serde_json::json!([
            {"can": "yamllint", "package": "pyyaml", "version": "6.0", "id": "CVE-1",
             "fixed": [], "severity": "HIGH", "summary": "s"},
            {"can": "yamllint", "package": "libc6", "version": "2.41", "id": "CVE-2",
             "fixed": ["2.42"], "severity": "", "summary": "s"}
        ])
        .to_string(),
    )
    .expect("osv");
    assert_eq!(
        ok(&cant(
            t,
            &[
                "factory",
                "advise",
                "--queue",
                "queue.json",
                "--osv",
                "osv.json"
            ]
        )),
        "queue.json: 1 published cans with known advisories\n"
    );
    let metrics = |day: &str| {
        cant(
            t,
            &[
                "factory",
                "metrics",
                "--queue",
                "queue.json",
                "--today",
                day,
                "--metrics",
                "metrics.json",
            ],
        )
    };
    assert_eq!(ok(&metrics("2026-12-29")), "metrics.json: 1 rows\n");
    // Out of quarantine: published again.
    ok(&reconcile(&[]));
    assert_eq!(ok(&metrics("2026-12-30")), "metrics.json: 2 rows\n");
    let m = text(&std::fs::read(t.join("metrics.json")).expect("metrics"));
    assert!(m.contains("\"quarantined\": 1"), "{m}");
    assert!(m.contains("\"severe_unfixed\": 1"), "{m}");
    let report = ok(&cant(
        t,
        &[
            "factory",
            "report",
            "--queue",
            "queue.json",
            "--today",
            "2026-12-30",
            "--metrics",
            "metrics.json",
        ],
    ));
    for want in [
        "**Published cans with known advisories:** 1: `yamllint` 2 (1 with a fix, worst high)",
        "`yamllint`: critical or high without a fix: CVE-1",
        "### Factory metrics, 2026-12-30 (against 2026-12-29)",
        "| Quarantined | 0 | 1 |",
    ] {
        assert!(report.contains(want), "{want}: {report}");
    }
    let queue = text(&std::fs::read(t.join("queue.json")).expect("queue"));
    assert!(
        queue.contains("\"date\": \"2026-12-30\""),
        "stamped: {queue}"
    );

    // Refused: a quarantine of no recipe (2), --quarantine without --recipes (2), osv.py
    // output that isn't, a metrics file that isn't, a date before the newest row, a bad date.
    std::fs::write(
        t.join("bad.toml"),
        "[[can]]\nname = \"other\"\nversions = [\"1\"]\nreason = \"r\"\nsince = \"2026-12-29\"\n",
    )
    .expect("bad");
    let o = reconcile(&["--quarantine", "bad.toml"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o.stderr).contains("`other` isn't a recipe"),
        "{}",
        text(&o.stderr)
    );
    let o = cant(
        t,
        &[
            "factory",
            "reconcile",
            "--queue",
            "queue.json",
            "--discovery",
            "d.json",
            "--quarantine",
            "quarantine.toml",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    std::fs::write(t.join("junk"), "{").expect("junk");
    let o = cant(
        t,
        &[
            "factory",
            "advise",
            "--queue",
            "queue.json",
            "--osv",
            "junk",
        ],
    );
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("junk"), "{}", text(&o.stderr));
    let o = cant(
        t,
        &[
            "factory",
            "report",
            "--queue",
            "queue.json",
            "--today",
            "2026-12-30",
            "--metrics",
            "junk",
        ],
    );
    assert_eq!(o.status.code(), Some(125));
    let o = metrics("2026-12-01");
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("before the newest row"),
        "{}",
        text(&o.stderr)
    );
    assert_eq!(metrics("2026-13-01").status.code(), Some(2));
}
