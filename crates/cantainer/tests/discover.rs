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

/// Writes `doc` into `home`'s cache as source `source`'s copy, fetched `age` seconds ago.
fn seed_catalog(home: &Path, source: &str, doc: &serde_json::Value, age: u64) {
    let bytes = doc.to_string().into_bytes();
    let dir = home.join(".cache/cantainer/catalogs").join(source);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("index.json"), &bytes).expect("write");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let state = serde_json::json!({
        "etag": null, "fetched": now - age,
        "sha256": cant_store::Digest::of_bytes(&bytes).hex(),
        "signer": format!("https://github.com/{source}/cans/.github/workflows/publish.yml@refs/heads/main"),
    });
    std::fs::write(dir.join("state.json"), state.to_string()).expect("write");
}

/// Source acme's catalog: jq, and a lookalike of server-memory.
fn acme() -> serde_json::Value {
    let mut jq = entry("jq", "JSON on the command line", serde_json::json!({}));
    jq["upstream"] = serde_json::json!({"type": "url", "name": "jq"});
    serde_json::json!({
        "catalog_version": 1,
        "publisher": {"name": "Acme", "namespace": "ghcr.io/acme", "url": "https://acme.example/cans/"},
        "generated": "2026-12-22T10:00:00Z",
        "cans": [jq, entry("server-memorry", "Knowledge-graph memory", serde_json::json!({}))],
    })
}

/// Records source acme in `home`'s sources.toml, its catalog at `url`.
fn add_acme(home: &Path, url: &str) {
    let dir = home.join(".config/cantainer");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(
        dir.join("sources.toml"),
        format!(
            "[[source]]\nname = \"acme\"\nurl = \"{url}\"\nnamespace = \"ghcr.io/acme\"\n\
             identity = \"https://github.com/acme/cans/.github/workflows/publish.yml@refs/heads/main\"\n\
             issuer = \"https://token.actions.githubusercontent.com\"\n"
        ),
    )
    .expect("write");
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
    assert_eq!(doc["cans"][0]["entry"]["name"], "mcp-server-fetch");
    assert_eq!(doc["cans"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        doc["catalogs"][0]["url"],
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
        text(&o.stderr)
            .contains("no can nope in the catalogs; look for one with: cant search nope")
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

#[test]
fn a_source_is_added_only_when_its_catalog_checks_out() {
    let home = tempfile::tempdir().expect("tempdir");
    let h = home.path();
    let add = |name: &str, url: &str| {
        cant(
            h,
            &[
                "source",
                "add",
                name,
                url,
                "--identity",
                "https://github.com/acme/x",
            ],
        )
    };
    let o = add("Acme", "https://acme.example/index.json");
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("a source's name is"),
        "{}",
        text(&o.stderr)
    );
    // A catalog in Cantainer's namespace (Can Hub's own) can't be another source.
    let official = h.join("official.json");
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../cant-registry/testdata/catalog.json"
        ),
        &official,
    )
    .expect("copy");
    let o = add("hub", &format!("file://{}", official.display()));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("Cantainer's own"),
        "{}",
        text(&o.stderr)
    );
    // No signature beside it: not added.
    let catalog = h.join("acme.json");
    std::fs::write(&catalog, acme().to_string()).expect("write");
    let o = add("acme", &format!("file://{}", catalog.display()));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("source acme not added"),
        "{}",
        text(&o.stderr)
    );
    assert!(!h.join(".config/cantainer/sources.toml").exists());
    let o = cant(h, &["source", "list"]);
    let out = text(&o.stdout);
    assert!(out.starts_with("NAME"), "{out}");
    assert!(
        out.contains("cantainer  ghcr.io/cantainer") && out.contains("(built in)"),
        "{out}"
    );
    let o = cant(h, &["source", "remove", "cantainer"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("built in"));
    let o = cant(h, &["source", "remove", "nope"]);
    assert!(text(&o.stderr).contains("no source named nope"));
    // A catalog that can't be read: no namespace to record.
    let o = add("gone", &format!("file://{}", h.join("gone.json").display()));
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("gone.json"), "{}", text(&o.stderr));

    // A source in the file is listed with the built-in one; removing it removes its cached
    // copy, and a copy that can't be removed is only a warning.
    add_acme(h, "https://acme.example/index.json");
    let out = text(&cant(h, &["source", "list"]).stdout);
    assert!(
        out.contains("acme       ghcr.io/acme       https://acme.example/index.json\n"),
        "{out}"
    );
    let cache = h.join(".cache/cantainer/catalogs");
    std::fs::create_dir_all(&cache).expect("mkdir");
    std::fs::write(cache.join("acme"), "not a directory").expect("write");
    let o = cant(h, &["source", "remove", "acme"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("catalogs/acme"),
        "{}",
        text(&o.stderr)
    );
    assert!(!text(&cant(h, &["source", "list"]).stdout).contains("acme"));
}

#[test]
fn catalog_build_refuses_a_canfile_it_cant_read() {
    let home = tempfile::tempdir().expect("tempdir");
    let h = home.path();
    let bad = h.join("Canfile");
    std::fs::write(&bad, "canfile_version = 0\nname = \"x\"\n").expect("write");
    let o = cant(
        h,
        &[
            "catalog",
            "build",
            "--name",
            "Acme",
            "--namespace",
            "ghcr.io/acme",
            "--url",
            "https://acme.example/",
            bad.to_str().expect("utf-8"),
        ],
    );
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("Canfile: "), "{}", text(&o.stderr));
}

#[test]
fn another_sources_cans_are_found_and_named_by_it() {
    let home = tempfile::tempdir().expect("tempdir");
    let h = home.path();
    seed(h, 0);
    seed_catalog(h, "acme", &acme(), 0);
    add_acme(h, "https://acme.example/cans/index.json");
    let o = cant(h, &["search", "memory"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("acme/server-memorry !"), "{out}");
    let err = text(&o.stderr);
    assert!(
        err.contains("2 cans of 4; cantainer catalog generated"),
        "{err}"
    );
    assert!(
        err.contains("acme catalog generated 2026-12-22 10:00 UTC"),
        "{err}"
    );
    assert!(
        err.contains("another source's can named like one of Cantainer's"),
        "{err}"
    );
    let o = cant(h, &["search", "--source", "acme", "--json"]);
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    let names: Vec<&str> = doc["cans"]
        .as_array()
        .expect("cans")
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(names, ["acme/jq", "acme/server-memorry"]);
    assert_eq!(doc["cans"][1]["lookalike"], "server-memory");
    assert_eq!(doc["cans"][0]["reference"], "ghcr.io/acme/jq:2.2.3");
    let o = cant(h, &["search", "--source", "nope"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("no source named nope"));
    // info by SOURCE/NAME or full reference.
    for name in ["acme/jq", "ghcr.io/acme/jq:2.2.3"] {
        let o = cant(h, &["info", name]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
        let out = text(&o.stdout);
        assert!(
            out.starts_with("acme/jq: JSON on the command line"),
            "{out}"
        );
        assert!(out.contains("publisher:   Acme (https://acme.example/cans/), source acme"));
        assert!(out.contains("run:         canx acme/jq"));
    }
    let o = canx(h, &["info", "acme/server-memorry"]);
    assert!(text(&o.stdout).contains("! looks like Cantainer's server-memory"));
    // canx resolves the name through the source, offline, before anything else.
    let o = canx(h, &["--offline", "acme/jq"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("ghcr.io/acme/jq:latest can't be used offline"),
        "{}",
        text(&o.stderr)
    );
    let o = canx(h, &["source", "list", "--json"]);
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    assert_eq!(doc[1]["name"], "acme");
    assert_eq!(doc[0]["built_in"], true);
    let o = cant(h, &["source", "remove", "acme"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(!h.join(".cache/cantainer/catalogs/acme").exists());
    let o = canx(h, &["--offline", "acme/jq"]);
    assert!(
        text(&o.stderr).contains("isn't a published can"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn a_source_that_cant_be_read_doesnt_hide_the_others() {
    let home = tempfile::tempdir().expect("tempdir");
    let h = home.path();
    seed(h, 0);
    add_acme(h, &format!("file://{}", h.join("missing.json").display()));
    let o = cant(h, &["search", "memory"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("server-memory"));
    assert!(
        text(&o.stderr).contains("the acme catalog:"),
        "{}",
        text(&o.stderr)
    );
    // Named, it is an error.
    let o = cant(h, &["search", "--source", "acme"]);
    assert_eq!(o.status.code(), Some(125));
    // A sources file that breaks a rule is refused, with its path.
    std::fs::write(
        h.join(".config/cantainer/sources.toml"),
        "[[source]]\nname = 1\n",
    )
    .expect("write");
    let o = cant(h, &["search", "memory"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("sources.toml"));
}

/// `cant catalog check` on Can Hub's own published catalog (a copy, with its signature): it
/// checks out against the hub workflow, and not against another identity. Network: Sigstore's
/// trust root (run with --include-ignored).
#[test]
#[ignore = "fetches Sigstore's trust root"]
fn catalog_check_reads_a_catalog_file_and_its_signature() {
    let home = tempfile::tempdir().expect("tempdir");
    let h = home.path();
    let testdata = concat!(env!("CARGO_MANIFEST_DIR"), "/../cant-registry/testdata");
    std::fs::copy(format!("{testdata}/catalog.json"), h.join("index.json")).expect("copy");
    std::fs::copy(
        format!("{testdata}/catalog.sigstore.json"),
        h.join("index.json.sigstore.json"),
    )
    .expect("copy");
    let hub = "https://github.com/cantainer/cans/.github/workflows/hub.yml@refs/heads/main";
    let o = cant(h, &["catalog", "check", "index.json", "--identity", hub]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("in ghcr.io/cantainer, generated"),
        "{}",
        text(&o.stdout)
    );
    let o = cant(
        h,
        &[
            "catalog",
            "check",
            "index.json",
            "--identity",
            "https://github.com/acme/x",
        ],
    );
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("signature doesn't check out"),
        "{}",
        text(&o.stderr)
    );
}

/// The real second catalog, arieradle/cans-template (the template publishers copy): added only
/// with its own signer, found and named by its source, its can trusted only once policy.toml
/// says so, checked against the catalog, and run. Network: GitHub Pages, ghcr.io, Sigstore (run
/// with --include-ignored).
#[test]
#[ignore = "fetches arieradle/cans-template's catalog and pulls its jq"]
fn a_real_second_catalog_end_to_end() {
    const URL: &str = "https://arieradle.github.io/cans-template/index.json";
    const ID: &str =
        "https://github.com/arieradle/cans-template/.github/workflows/publish.yml@refs/heads/main";
    let home = tempfile::tempdir().expect("tempdir");
    let h = home.path();
    let add = || cant(h, &["source", "add", "arieradle", URL, "--identity", ID]);
    // Another identity: not added.
    let o = cant(
        h,
        &[
            "source",
            "add",
            "arieradle",
            URL,
            "--identity",
            "https://github.com/acme/x",
        ],
    );
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("not added"), "{}", text(&o.stderr));
    let o = add();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("added source arieradle: "), "{out}");
    assert!(
        out.contains(" in ghcr.io/arieradle, catalog signed by "),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "match    = \"ghcr.io/arieradle/*\"\nidentity = \"{ID}\""
        )),
        "{out}"
    );
    let o = add();
    assert!(text(&o.stderr).contains("already a source named arieradle"));
    let o = cant(h, &["search", "jq"]);
    assert!(
        text(&o.stdout).contains("arieradle/jq"),
        "{}",
        text(&o.stdout)
    );
    // Not trusted yet: --verify can't pull it.
    let o = cant(h, &["info", "--verify", "arieradle/jq"]);
    assert_eq!(o.status.code(), Some(125), "{}", text(&o.stdout));
    // Nor can `catalog check --pull`: each can it can't pull is a problem.
    let o = cant(h, &["catalog", "check", URL, "--identity", ID, "--pull"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("wrong: ghcr.io/arieradle/jq:"),
        "{}",
        text(&o.stdout)
    );
    // Trusted by the rule the user writes.
    std::fs::write(
        h.join(".config/cantainer/policy.toml"),
        format!(
            "[[trust]]\nmatch = \"ghcr.io/arieradle/*\"\nidentity = \"{ID}\"\n\
             issuer = \"https://token.actions.githubusercontent.com\"\n"
        ),
    )
    .expect("write");
    let o = cant(h, &["info", "--verify", "arieradle/jq"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("its label is what the catalog claims"),
        "{}",
        text(&o.stdout)
    );
    let o = cant(h, &["catalog", "check", URL, "--identity", ID, "--pull"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}{}",
        text(&o.stdout),
        text(&o.stderr)
    );
    assert!(text(&o.stdout).contains("checked, as the catalog says"));
    let o = cant(h, &["approve", "arieradle/jq"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let o = canx(h, &["arieradle/jq", "--version"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(text(&o.stdout).starts_with("jq-"), "{}", text(&o.stdout));
    // Added again, with the rule in place: it says what trusts its cans.
    let o = cant(h, &["source", "remove", "arieradle"]);
    assert_eq!(o.status.code(), Some(0));
    let o = add();
    assert!(
        text(&o.stdout).contains("they are trusted by entry ghcr.io/arieradle/*"),
        "{}",
        text(&o.stdout)
    );
}
