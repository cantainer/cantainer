//! `cant search`, `cant info` and their `canx` forms, against a catalog copy seeded in the
//! cache as one whose signature was checked when fetched (no network). The fetch, cache and
//! signature logic is tested in cant-registry (catalog.rs).
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::path::Path;
use std::process::{Command, Output};

const CANT: &str = env!("CARGO_BIN_EXE_cant");

fn command(program: &Path, home: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(program);
    c.args(args)
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C");
    if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
        c.env("LLVM_PROFILE_FILE", v);
    }
    c
}

fn cant(home: &Path, args: &[&str]) -> Output {
    command(Path::new(CANT), home, args)
        .output()
        .expect("run cant")
}

fn canx(home: &Path, args: &[&str]) -> Output {
    let link = home.join("canx");
    if !link.exists() {
        std::os::unix::fs::symlink(CANT, &link).expect("symlink");
    }
    command(&link, home, args).output().expect("run canx")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn entry(name: &str, description: &str, rights: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "name": name, "description": description, "category": "mcp-server",
        "upstream": {"type": "npm", "name": format!("@modelcontextprotocol/{name}")},
        "latest": "2.2.3", "tags": {"latest": "2.2.3"},
        "versions": [{"version": "2.2.3", "index": format!("sha256:{}", "a".repeat(64)),
            "platforms": [
                {"platform": "linux/amd64", "manifest": format!("sha256:{}", "b".repeat(64))},
                {"platform": "linux/arm64", "manifest": format!("sha256:{}", "c".repeat(64))},
                {"platform": "darwin/arm64", "manifest": format!("sha256:{}", "d".repeat(64))}]}],
        "rights": rights, "label": [],
    })
}

/// Writes a catalog copy into `home`'s cache, fetched `age` seconds ago.
fn seed(home: &Path, age: u64) -> Vec<u8> {
    seed_with(
        home,
        age,
        serde_json::json!({"write": ["~/.local/share/mcp-memory"]}),
    )
}

/// The same, with server-memory claiming `rights`.
fn seed_with(home: &Path, age: u64, rights: serde_json::Value) -> Vec<u8> {
    let doc = serde_json::json!({
        "catalog_version": 1,
        "publisher": {"name": "Cantainer", "namespace": "ghcr.io/cantainer", "url": "https://cantainer.github.io/cans/"},
        "generated": "2026-12-21T13:34:23Z",
        "cans": [
            entry("mcp-server-fetch", "Fetches web pages", serde_json::json!({"network": "any"})),
            entry("server-memory", "Knowledge-graph memory", rights),
        ],
    });
    let bytes = doc.to_string().into_bytes();
    let dir = home.join(".cache/cantainer/catalogs/cantainer");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("index.json"), &bytes).expect("write");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let state = serde_json::json!({
        "etag": null, "fetched": now - age,
        "sha256": cant_store::Digest::of_bytes(&bytes).hex(),
        "signer": "https://github.com/cantainer/cans/.github/workflows/hub.yml@refs/heads/main",
    });
    std::fs::write(dir.join("state.json"), state.to_string()).expect("write");
    bytes
}

#[test]
fn search_lists_matches_best_first_with_the_catalogs_age() {
    let home = tempfile::tempdir().expect("tempdir");
    seed(home.path(), 60);
    let o = cant(home.path(), &["search", "memory"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.starts_with("NAME"), "{out}");
    assert!(
        out.contains("server-memory") && !out.contains("mcp-server-fetch"),
        "{out}"
    );
    let err = text(&o.stderr);
    assert!(
        err.contains("1 can of 2; catalog generated 2026-12-21 13:34 UTC, fetched 1 min ago"),
        "{err}"
    );
    // Nothing matches: exit 1, nothing on stdout.
    let o = cant(home.path(), &["search", "kubernetes"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    // Filters, and JSON for agents.
    let o = cant(home.path(), &["search", "--network", "any", "--json"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    assert_eq!(doc["cans"][0]["name"], "mcp-server-fetch");
    assert_eq!(doc["cans"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        doc["catalog"]["url"],
        "https://cantainer.github.io/cans/index.json"
    );
    let o = cant(home.path(), &["search", "--here"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
}

#[test]
fn info_shows_claims_as_claims() {
    let home = tempfile::tempdir().expect("tempdir");
    seed(home.path(), 0);
    let o = cant(home.path(), &["info", "server-memory"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(
        out.starts_with("server-memory: Knowledge-graph memory\n"),
        "{out}"
    );
    assert!(out.contains("a claim until the can is checked"), "{out}");
    assert!(
        out.contains("! read and write ~/.local/share/mcp-memory"),
        "{out}"
    );
    assert!(
        out.contains("reference:   ghcr.io/cantainer/server-memory:2.2.3"),
        "{out}"
    );
    assert!(out.contains("Not checked"), "{out}");
    let o = cant(home.path(), &["info", "--json", "server-memory"]);
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    assert!(doc.get("verified").is_none());
    let o = cant(home.path(), &["info", "nope"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("no can nope in the catalog; look for one with: cant search nope")
    );
}

#[test]
fn canx_takes_search_and_info_and_reserves_the_other_words() {
    let home = tempfile::tempdir().expect("tempdir");
    seed(home.path(), 0);
    let o = canx(home.path(), &["search", "fetch"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("mcp-server-fetch"));
    let o = canx(home.path(), &["info", "mcp-server-fetch"]);
    assert!(
        text(&o.stdout).contains("! network: any host"),
        "{}",
        text(&o.stdout)
    );
    let o = canx(home.path(), &["list"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("`canx list` isn't a command yet")
            && text(&o.stderr).contains("canx -- list")
    );
    // After `--`, a reserved word is a can's name.
    let o = canx(home.path(), &["--offline", "--", "search"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("ghcr.io/cantainer/search:latest can't be used offline"),
        "{}",
        text(&o.stderr)
    );
    let o = canx(home.path(), &["help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(text(&o.stdout).contains("Run a published can"));
}

#[test]
fn the_cached_copy_is_used_offline_and_when_a_refresh_fails() {
    let home = tempfile::tempdir().expect("tempdir");
    // Nothing cached: offline is an error.
    let o = cant(home.path(), &["search", "--offline"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("run it once without --offline"),
        "{}",
        text(&o.stderr)
    );
    // A stale copy, and a refresh that fails (a debug build reads CANT_CATALOG_URL): the copy,
    // with a warning.
    seed(home.path(), 7200);
    let missing = home.path().join("missing.json");
    let mut c = command(Path::new(CANT), home.path(), &["search", "memory"]);
    c.env("CANT_CATALOG_URL", format!("file://{}", missing.display()));
    let o = c.output().expect("run");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let err = text(&o.stderr);
    assert!(
        err.contains("couldn't refresh the cantainer catalog")
            && err.contains("using the copy fetched earlier"),
        "{err}"
    );
    assert!(err.contains("fetched 2 h ago"), "{err}");
    // --offline uses it however old, without trying.
    let o = cant(home.path(), &["search", "--offline", "memory"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(!text(&o.stderr).contains("couldn't refresh"));
}

/// A catalog that understates what a can asks for is caught: `--verify` pulls the real
/// server-memory 2.2.3 from ghcr.io (network: run with --include-ignored), which also writes
/// ~/.local/share/mcp-memory and receives HOME, and `cant info` lists both and exits 1. Run
/// again, the can is in the store and nothing is downloaded.
#[test]
#[ignore = "pulls ghcr.io/cantainer/server-memory:2.2.3"]
fn verify_catches_a_catalog_that_understates_a_can() {
    let home = tempfile::tempdir().expect("tempdir");
    seed_with(home.path(), 0, serde_json::json!({}));
    let o = cant(home.path(), &["info", "--verify", "server-memory"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(
        out.contains("Checked against the can just pulled: THE CATALOG IS WRONG"),
        "{out}"
    );
    assert!(
        out.contains(
            "the can asks to read and write ~/.local/share/mcp-memory; the catalog doesn't say so"
        ),
        "{out}"
    );
    let o = cant(home.path(), &["info", "--json", "server-memory"]);
    assert_eq!(o.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    assert_eq!(doc["verified"]["from"], "in the store");
    assert!(
        doc["verified"]["differences"]
            .as_array()
            .is_some_and(|d| !d.is_empty())
    );
    assert_eq!(
        doc["verified"]["reference"],
        "ghcr.io/cantainer/server-memory:2.2.3"
    );
}
