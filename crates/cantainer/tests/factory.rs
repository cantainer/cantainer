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
