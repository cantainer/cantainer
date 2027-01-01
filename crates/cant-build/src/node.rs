//! The `node` preset (docs/reference/canfile.md §5): an npm package on the official Node build.
//!
//! `--lock` pins Node's archive for every architecture (checked against nodejs.org's
//! `SHASUMS256.txt`) and resolves the package's tree with npm inside a cant that has the
//! network but not `~`. A build downloads every package itself, checks its `integrity`, and runs
//! `npm ci --offline` inside a cant with no network, from a lockfile whose `resolved` entries
//! point at those verified files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cant_registry::fetch::Expect;
use serde_json::{Value, json};

use super::archive::{self, Compression, Kind};
use super::canfile::{Lock, NpmPackage, PeerMeta, Pinned, Recipe, SourceFile, is_darwin};
use super::make::{Env, Staged, check_listed, run_in_cant};

/// Files a program needs to resolve host names (as the network cants grant them).
const RESOLVER: &str =
    r#""/etc/nsswitch.conf", "/etc/hosts", "/etc/resolv.conf", "/etc/host.conf", "/etc/gai.conf""#;

/// Node's name for a lock key's architecture.
fn node_arch(arch: &str) -> &'static str {
    if arch == "amd64" { "x64" } else { "arm64" }
}

/// The top directory of Node's archive for lock key `key`: `node-v24.22.3-linux-x64`,
/// `node-v24.22.3-darwin-arm64`.
pub(crate) fn top_dir(version: &str, key: &str) -> String {
    let os = if is_darwin(key) { "darwin" } else { "linux" };
    format!("node-v{version}-{os}-{}", node_arch(key))
}

pub fn tarball_url(version: &str, arch: &str) -> String {
    format!(
        "https://nodejs.org/dist/v{version}/{}.tar.xz",
        top_dir(version, arch)
    )
}

/// This machine's Node, which runs npm: the lock's, or, when the Canfile doesn't build for this
/// machine (no `[build.darwin]`, locked on a Mac), fetched and checked against the release's
/// `SHASUMS256.txt` (`sums`, read from `sums_url`), for `--lock` only (never pinned). `here` is
/// [`super::make::tools_key`].
fn own_node(
    version: &str,
    sums: &str,
    sums_url: &str,
    runtime: &BTreeMap<String, Pinned>,
    here: &str,
    env: &Env,
) -> Result<Pinned, String> {
    if let Some(p) = runtime.get(here) {
        return Ok(p.clone());
    }
    let url = tarball_url(version, here);
    let got = env.fetch(&url, &Expect::Anything)?;
    check_listed(sums, &url, &got.sha256).map_err(|e| format!("{sums_url}: {e}"))?;
    Ok(Pinned {
        url,
        sha256: got.sha256,
    })
}

/// Pins Node for every architecture and resolves the package's tree.
pub fn lock(
    r: &Recipe,
    package: &str,
    node_version: &str,
    arch: &str,
    env: &Env,
) -> Result<Lock, String> {
    let sums_url = format!("https://nodejs.org/dist/v{node_version}/SHASUMS256.txt");
    let sums = env.fetch(&sums_url, &Expect::Anything)?;
    let sums = std::fs::read_to_string(&sums.path).map_err(|e| format!("{sums_url}: {e}"))?;
    let mut runtime = BTreeMap::new();
    for a in r.targets() {
        let url = tarball_url(node_version, &a);
        let got = env.fetch(&url, &Expect::Anything)?;
        check_listed(&sums, &url, &got.sha256).map_err(|e| format!("{sums_url}: {e}"))?;
        runtime.insert(
            a,
            Pinned {
                url,
                sha256: got.sha256,
            },
        );
    }
    let own = own_node(node_version, &sums, &sums_url, &runtime, arch, env)?;
    let tools = tools(env, node_version, arch, &own)?;

    // npm resolves the tree in a scratch project, inside a cant: the network, but not `~`.
    let staged = Staged::new(env, &r.canfile.name)?;
    let project = staged.root.join("resolve");
    let home = staged.root.join("home");
    for d in [&project, &home] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    write_json(
        &project.join("package.json"),
        &package_json(package, &r.canfile.version, &r.canfile.build.overrides),
    )?;
    let manifest = npm_manifest(&tools, &[&project, &home], &home, true);
    let out = run_in_cant(
        &staged,
        "npm-resolve",
        &manifest,
        &[
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--save-exact",
        ],
        &project,
    )?;
    if !out.status.success() {
        return Err(format!(
            "npm couldn't resolve {package}@{}: {}",
            r.canfile.version,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = std::fs::read_to_string(project.join("package-lock.json"))
        .map_err(|e| format!("npm wrote no package-lock.json: {e}"))?;
    let json: Value = serde_json::from_str(&text).map_err(|e| format!("package-lock.json: {e}"))?;
    let mut npm = npm_entries(&json)?;
    check_overrides(&r.canfile.build.overrides, &npm)?;
    npm_sources(
        &|url: &str| env.fetch(url, &Expect::Anything).map(|got| got.sha256),
        &mut npm,
    )?;
    Ok(Lock {
        runtime,
        npm,
        ..Lock::default()
    })
}

/// Pins the source of every package whose license is copyleft or unknown (design/CANS.md §8): its tarball, which is the
/// package's source as npm publishes it, by SHA-256 (npm pins it by SHA-512 only).
fn npm_sources(
    sha256_of: &dyn Fn(&str) -> Result<String, String>,
    entries: &mut BTreeMap<String, NpmPackage>,
) -> Result<(), String> {
    for p in entries.values_mut() {
        if !cant_pack::sbom::needs_source(p.license.as_deref()) {
            continue;
        }
        p.source = Some(SourceFile {
            url: p.resolved.clone(),
            sha256: sha256_of(&p.resolved)?,
        });
    }
    Ok(())
}

/// Stages Node and the package's tree for lock key `arch` under `staged.app`. npm always runs
/// on this machine's Node; for darwin it is told the platform (`--os`, `--cpu`), so optional
/// packages with native code are the Mac's, and the can gets darwin's own `node`.
pub fn stage(
    r: &Recipe,
    lock: &Lock,
    package: &str,
    node_version: &str,
    arch: &str,
    env: &Env,
    staged: &Staged,
) -> Result<(), String> {
    let pinned = lock
        .runtime
        .get(arch)
        .ok_or_else(|| format!("the lock has no Node for {arch}; remake it with --lock"))?;
    let here = super::make::tools_key();
    let host = lock
        .runtime
        .get(&here)
        .ok_or_else(|| format!("the lock has no Node for {here}; remake it with --lock"))?;
    let tools = tools(env, node_version, &here, host)?;
    let bin = staged.app.join("bin");
    std::fs::create_dir_all(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    if is_darwin(arch) {
        let got = env.fetch(&pinned.url, &Expect::Sha256(pinned.sha256.clone()))?;
        archive::unpack(
            &got.path,
            Kind::Tar(Compression::Xz),
            Some(&top_dir(node_version, arch)),
            &staged.app,
            |p| p == "bin/node",
        )?;
        if !bin.join("node").is_file() {
            return Err(format!("{} has no bin/node", pinned.url));
        }
    } else {
        std::fs::copy(tools.join("bin/node"), bin.join("node"))
            .map_err(|e| format!("{}: {e}", bin.display()))?;
    }

    // Every package, downloaded and checked here; npm then installs from these files only.
    // npm reads a `file:` path as a directory unless it ends in `.tgz`, so each verified file
    // is linked into the staging root under such a name.
    let tarballs = staged.root.join("tarballs");
    std::fs::create_dir_all(&tarballs).map_err(|e| format!("{}: {e}", tarballs.display()))?;
    let mut local = BTreeMap::new();
    for (i, (key, p)) in lock.npm.iter().enumerate() {
        let got = env.fetch(&p.resolved, &Expect::Integrity(p.integrity.clone()))?;
        let at = tarballs.join(format!("{i}.tgz"));
        if std::fs::hard_link(&got.path, &at).is_err() {
            std::fs::copy(&got.path, &at).map_err(|e| format!("{}: {e}", at.display()))?;
        }
        local.insert(key.clone(), at);
    }
    let app = staged.app.join("app");
    let home = staged.root.join("home");
    for d in [&app, &home] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    write_json(
        &app.join("package.json"),
        &package_json(package, &r.canfile.version, &r.canfile.build.overrides),
    )?;
    write_json(
        &app.join("package-lock.json"),
        &rebuilt_lock(
            package,
            &r.canfile.version,
            &r.canfile.build.overrides,
            &lock.npm,
            &local,
        ),
    )?;
    let mut manifest = npm_manifest(&tools, &[&app, &home], &home, false);
    manifest.push_str(&format!(
        "fs.ro = [{}, {}]\n",
        toml_path(&tools),
        toml_path(&tarballs)
    ));
    let mut args = vec![
        "ci",
        "--offline",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
    ];
    if is_darwin(arch) {
        args.extend(["--os=darwin", "--cpu=arm64"]);
    }
    let out = run_in_cant(staged, "npm-ci", &manifest, &args, &app)?;
    if !out.status.success() {
        return Err(format!(
            "npm ci failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // npm's own files name this machine's paths; the `.bin` links point back into the tree.
    for f in [
        "package.json",
        "package-lock.json",
        "node_modules/.package-lock.json",
    ] {
        let _ = std::fs::remove_file(app.join(f));
    }
    let _ = std::fs::remove_dir_all(app.join("node_modules/.bin"));
    prune(&app.join("node_modules"), package)?;
    let program = app
        .join("node_modules")
        .join(package)
        .join(&r.canfile.build.run);
    if !program.is_file() {
        return Err(format!(
            "{package} has no `{}` (build.run)",
            r.canfile.build.run
        ));
    }
    Ok(())
}

/// Where the package's own files are in the staged tree (its license is looked for there).
pub fn package_dir(staged: &Staged, package: &str) -> PathBuf {
    staged.app.join("app/node_modules").join(package)
}

/// The SBOM's packages: Node itself and every npm package, each owning the files under its
/// directory (`app_in_can` is `opt/can/<name>`).
pub fn sbom_packages(
    lock: &Lock,
    node_version: &str,
    arch: &str,
    app_in_can: &str,
) -> Vec<cant_pack::sbom::SourcePackage> {
    let url = lock
        .runtime
        .get(arch)
        .map(|p| p.url.clone())
        .unwrap_or_default();
    let mut out = vec![cant_pack::sbom::SourcePackage {
        purl: format!("pkg:generic/node@{node_version}?download_url={url}"),
        name: "node".into(),
        version: node_version.into(),
        license: Some("MIT".into()),
        license_file: None,
        embedded: Vec::new(),
        sources: Vec::new(),
        source_package: None,
        prefix: format!("{app_in_can}/bin/node"),
    }];
    for (key, p) in &lock.npm {
        let name = key.rsplit("node_modules/").next().unwrap_or(key);
        out.push(cant_pack::sbom::SourcePackage {
            purl: format!("pkg:npm/{}@{}", name.replacen('@', "%40", 1), p.version),
            name: name.into(),
            version: p.version.clone(),
            license: p.license.clone(),
            license_file: None,
            embedded: Vec::new(),
            sources: p
                .source
                .iter()
                .map(|f| cant_pack::sbom::SourceRef {
                    url: f.url.clone(),
                    sha256: f.sha256.clone(),
                })
                .collect(),
            source_package: None,
            prefix: format!("{app_in_can}/app/{key}"),
        });
    }
    out
}

/// What the preset drops from dependencies: source maps, TypeScript sources and Markdown
/// (docs/reference/canfile.md §5).
const DROPPED: &[&str] = &[".map", ".ts", ".mts", ".cts", ".md"];

/// Drops [`DROPPED`] files from the installed tree under `node_modules`, except from the
/// server's own package (`package`), which keeps everything upstream shipped but its source
/// maps: a server may read its own Markdown or TypeScript at runtime (`exa-mcp-server` reads
/// `skills/*/SKILL.md`). Packages nested in its `node_modules` are dependencies. License
/// files (`LICENSE.md`) are always kept.
fn prune(node_modules: &Path, package: &str) -> Result<(), String> {
    let own = format!("{package}/");
    for rel in archive::walk(node_modules)? {
        let path = rel.to_string_lossy();
        let in_own = path
            .strip_prefix(&own)
            .is_some_and(|rest| !rest.split('/').any(|c| c == "node_modules"));
        let dropped: &[&str] = if in_own { &[".map"] } else { DROPPED };
        if dropped.iter().any(|ext| path.ends_with(ext)) && !crate::make::is_license_name(&path) {
            let file = node_modules.join(&rel);
            std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        }
    }
    Ok(())
}

/// This machine's Node and npm for running npm, unpacked once per pinned archive.
fn tools(env: &Env, version: &str, arch: &str, pinned: &Pinned) -> Result<PathBuf, String> {
    let dir = env.cache.join("tools").join(&pinned.sha256);
    if dir.join("complete").is_file() {
        return Ok(dir);
    }
    let got = env.fetch(&pinned.url, &Expect::Sha256(pinned.sha256.clone()))?;
    let tmp = env
        .cache
        .join("tools")
        .join(format!(".{}-{}", pinned.sha256, std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let top = top_dir(version, arch);
    archive::unpack(
        &got.path,
        Kind::Tar(Compression::Xz),
        Some(&top),
        &tmp,
        |p| p == "bin/node" || p.starts_with("lib/node_modules/npm/"),
    )?;
    if !tmp.join("bin/node").is_file() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(format!("{} has no {top}/bin/node", pinned.url));
    }
    std::fs::write(tmp.join("complete"), b"").map_err(|e| format!("{}: {e}", tmp.display()))?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&tmp, &dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// A manifest that runs npm with this Node: may write `rw`, reads its own files, and has the
/// network only when resolving. `chmod_by_path`: npm marks packages' `bin` scripts executable
/// (safe modes only, and only where it may write).
fn npm_manifest(tools: &Path, rw: &[&Path], home: &Path, network: bool) -> String {
    let rw: Vec<String> = rw.iter().map(|p| toml_path(p)).collect();
    let mut m = format!(
        "description = \"npm, for cant build\"\n[entrypoint]\npath = {}\nargs = [{}]\n\
         [env]\nset = {{ HOME = {}, npm_config_cache = {}, npm_config_update_notifier = \"false\", OPENSSL_CONF = \"/dev/null\" }}\n\
         [capabilities]\nnetwork = {network}\nchmod_by_path = true\nfs.rw = [{}]\n",
        toml_path(&tools.join("bin/node")),
        toml_path(&tools.join("lib/node_modules/npm/bin/npm-cli.js")),
        toml_path(home),
        toml_path(&home.join(".npm")),
        rw.join(", "),
    );
    if network {
        m.push_str(&format!("fs.ro = [{}, {RESOLVER}]\n", toml_path(tools)));
    }
    m
}

fn toml_path(p: &Path) -> String {
    toml::Value::String(p.to_string_lossy().into_owned()).to_string()
}

/// The scratch project's `package.json`: the package, and `[build.overrides]` as npm's
/// top-level `overrides` (every package of that name in the tree, at that exact version).
fn package_json(package: &str, version: &str, overrides: &BTreeMap<String, String>) -> Value {
    let mut v = json!({
        "name": "can",
        "version": "0.0.0",
        "private": true,
        "dependencies": { package: version },
    });
    if !overrides.is_empty() {
        v["overrides"] = json!(overrides);
    }
    v
}

/// Every override must have changed something: a package of that name, at that version, in
/// the tree npm resolved. One that matches nothing is stale (upstream dropped the package, or
/// moved past it) and is refused, so the Canfile never claims a fix it doesn't make.
fn check_overrides(
    overrides: &BTreeMap<String, String>,
    tree: &BTreeMap<String, NpmPackage>,
) -> Result<(), String> {
    let stale: Vec<String> = overrides
        .iter()
        .filter(|(name, v)| {
            !tree.iter().any(|(key, p)| {
                key.rsplit("node_modules/").next() == Some(name.as_str()) && &p.version == *v
            })
        })
        .map(|(name, v)| format!("{name}@{v}"))
        .collect();
    if stale.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "build.overrides: {} matches nothing in the tree; remove it",
            stale.join(", ")
        ))
    }
}

fn write_json(path: &Path, v: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The `[lock.npm]` entries of npm's `package-lock.json`: every package, with what `npm ci`
/// needs to rebuild the tree. Refuses links, non-https sources and keys outside `node_modules`.
pub fn npm_entries(lock: &Value) -> Result<BTreeMap<String, NpmPackage>, String> {
    let packages = lock
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("package-lock.json has no `packages` (npm 7 or later writes them)")?;
    let mut out = BTreeMap::new();
    for (key, v) in packages {
        if key.is_empty() {
            continue; // the scratch project itself
        }
        if !valid_key(key) {
            return Err(format!(
                "package-lock.json: `{key}` is not a node_modules path"
            ));
        }
        let s = |f: &str| v.get(f).and_then(Value::as_str).map(str::to_owned);
        if v.get("link").and_then(Value::as_bool) == Some(true) {
            return Err(format!(
                "{key} is a link; cans take packages from the registry only"
            ));
        }
        let resolved = s("resolved").unwrap_or_default();
        if !resolved.starts_with("https://") {
            return Err(format!(
                "{key}: `{resolved}` is not an https:// package source"
            ));
        }
        let integrity = s("integrity").unwrap_or_default();
        if !integrity.starts_with("sha512-") {
            return Err(format!("{key} has no sha512 integrity"));
        }
        let map = |f: &str| -> BTreeMap<String, String> {
            v.get(f)
                .and_then(Value::as_object)
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                        .collect()
                })
                .unwrap_or_default()
        };
        let list = |f: &str| -> Vec<String> {
            v.get(f)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let peer_meta = v
            .get("peerDependenciesMeta")
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .map(|(k, m)| {
                        let optional = m.get("optional").and_then(Value::as_bool) == Some(true);
                        (k.clone(), PeerMeta { optional })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.insert(
            key.clone(),
            NpmPackage {
                version: s("version").ok_or_else(|| format!("{key} has no version"))?,
                resolved,
                integrity,
                license: s("license"),
                source: None,
                dependencies: map("dependencies"),
                optional_dependencies: map("optionalDependencies"),
                peer_dependencies: map("peerDependencies"),
                peer_dependencies_meta: peer_meta,
                optional: v.get("optional").and_then(Value::as_bool) == Some(true),
                peer: v.get("peer").and_then(Value::as_bool) == Some(true),
                os: list("os"),
                cpu: list("cpu"),
                bin: map("bin"),
                has_install_script: v.get("hasInstallScript").and_then(Value::as_bool)
                    == Some(true),
            },
        );
    }
    Ok(out)
}

/// `node_modules/a`, `node_modules/@s/b/node_modules/c`: only plain components, starting with
/// `node_modules`, never `..`.
fn valid_key(key: &str) -> bool {
    // By segment: `Path::components` would quietly drop a `.` in the middle.
    key.starts_with("node_modules/")
        && !key.contains('\\')
        && key
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != ".." && !s.contains('\0'))
}

/// npm's `package-lock.json` again, from `[lock.npm]`, with every `resolved` pointing at the
/// verified local file (`file:`), so `npm ci --offline` needs neither the network nor a cache.
pub fn rebuilt_lock(
    package: &str,
    version: &str,
    overrides: &BTreeMap<String, String>,
    entries: &BTreeMap<String, NpmPackage>,
    local: &BTreeMap<String, PathBuf>,
) -> Value {
    let mut packages = serde_json::Map::new();
    let mut root =
        json!({ "name": "can", "version": "0.0.0", "dependencies": { package: version } });
    if !overrides.is_empty() {
        root["overrides"] = json!(overrides);
    }
    packages.insert(String::new(), root);
    for (key, p) in entries {
        let mut e = serde_json::to_value(p).unwrap_or_default();
        if let Some(obj) = e.as_object_mut() {
            // Ours, not npm's.
            obj.remove("source");
            if let Some(path) = local.get(key) {
                obj.insert("resolved".into(), format!("file:{}", path.display()).into());
            }
        }
        packages.insert(key.clone(), e);
    }
    json!({
        "name": "can",
        "version": "0.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": packages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Canfile without [build.darwin] locked on a Mac: the Mac's Node isn't in the lock, so it
    /// is fetched and checked against the release's SHASUMS256.txt (a file it doesn't list fails).
    #[test]
    #[ignore = "needs the network"]
    fn own_node_is_fetched_when_the_lock_has_none() {
        let home = tempfile::tempdir().expect("home");
        let env = Env::new(home.path(), &super::super::make::tests::test_context());
        let mine = Pinned {
            url: "https://example.invalid/node.tar.xz".into(),
            sha256: "a".repeat(64),
        };
        let runtime = BTreeMap::from([("arm64".to_string(), mine.clone())]);
        let sums_url = "https://nodejs.org/dist/v24.22.3/SHASUMS256.txt";
        let got = env.fetch(sums_url, &Expect::Anything).expect("sums");
        let sums = std::fs::read_to_string(&got.path).expect("read");
        // In the lock: taken from it, nothing fetched.
        assert_eq!(
            own_node("24.22.3", &sums, sums_url, &runtime, "arm64", &env).expect("lock's"),
            mine
        );
        let p =
            own_node("24.22.3", &sums, sums_url, &runtime, "darwin/arm64", &env).expect("fetched");
        assert_eq!(p.url, tarball_url("24.22.3", "darwin/arm64"));
        assert_eq!(p.sha256.len(), 64);
        let e = own_node("24.22.3", "", sums_url, &runtime, "darwin/arm64", &env)
            .expect_err("not listed");
        assert!(e.contains(sums_url), "{e}");
    }

    #[test]
    fn the_servers_own_package_keeps_its_markdown_and_typescript() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nm = dir.path();
        let files = [
            "@scope/server/dist/index.js",
            "@scope/server/dist/index.js.map",
            "@scope/server/skills/a/SKILL.md",
            "@scope/server/src/tool.ts",
            "@scope/server/node_modules/nested/README.md",
            "@scope/server/node_modules/nested/index.js",
            "dep/README.md",
            "dep/LICENSE.md",
            "dep/index.d.ts",
            "dep/index.js",
            "dep/index.js.map",
            "@scope/server-other/README.md",
        ];
        for f in files {
            let p = nm.join(f);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(&p, "x").expect("write");
        }
        prune(nm, "@scope/server").expect("prune");
        let kept: Vec<String> = archive::walk(nm)
            .expect("walk")
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            kept,
            [
                "@scope/server/dist/index.js",
                "@scope/server/node_modules/nested/index.js",
                "@scope/server/skills/a/SKILL.md",
                "@scope/server/src/tool.ts",
                "dep/LICENSE.md",
                "dep/index.js",
            ]
        );
        assert!(prune(&nm.join("missing"), "x").is_err());
    }

    #[test]
    fn staging_needs_node_pinned_for_the_target_and_for_this_machine() {
        let home = tempfile::tempdir().expect("tempdir");
        let env = Env {
            cache: home.path().join("cache"),
            ctx: super::super::make::tests::test_context(),
        };
        let staged = Staged::new(&env, "node-test").expect("staged");
        let r = super::super::canfile::parse(
            super::super::canfile::tests::GITHUB,
            super::super::canfile::Options::default(),
        )
        .expect("recipe");
        let pinned = Pinned {
            url: "https://example.com/node.tar.xz".into(),
            sha256: "0".repeat(64),
        };
        let mut lock = Lock::default();
        let e = stage(&r, &lock, "p", "24.0.0", "target", &env, &staged).expect_err("no target");
        assert_eq!(e, "the lock has no Node for target; remake it with --lock");
        lock.runtime.insert("target".into(), pinned);
        let e = stage(&r, &lock, "p", "24.0.0", "target", &env, &staged).expect_err("no host");
        assert_eq!(
            e,
            format!(
                "the lock has no Node for {}; remake it with --lock",
                super::super::make::tools_key()
            )
        );
    }

    const LOCK: &str = r#"{
      "name": "can", "lockfileVersion": 3, "requires": true,
      "packages": {
        "": { "name": "can", "dependencies": { "@m/server": "2.2.1" } },
        "node_modules/@m/server": {
          "version": "2.2.1",
          "resolved": "https://registry.npmjs.org/@m/server/-/server-2.2.1.tgz",
          "integrity": "sha512-AAAA",
          "license": "MIT",
          "dependencies": { "zod": "^4.2.0" },
          "bin": { "server": "dist/index.js" },
          "engines": { "node": ">=24" }
        },
        "node_modules/zod": {
          "version": "4.2.1",
          "resolved": "https://registry.npmjs.org/zod/-/zod-4.2.1.tgz",
          "integrity": "sha512-BBBB",
          "peerDependencies": { "x": "*" },
          "peerDependenciesMeta": { "x": { "optional": true } },
          "optional": true, "peer": true, "os": ["linux"], "cpu": ["arm64"],
          "hasInstallScript": true,
          "funding": { "url": "https://example.com" }
        }
      }
    }"#;

    #[test]
    fn npm_lockfiles_become_lock_entries_and_back() {
        let lock: Value = serde_json::from_str(LOCK).expect("json");
        let e = npm_entries(&lock).expect("entries");
        assert_eq!(e.len(), 2);
        let s = &e["node_modules/@m/server"];
        assert_eq!(s.license.as_deref(), Some("MIT"));
        assert_eq!(s.dependencies["zod"], "^4.2.0");
        assert_eq!(s.bin["server"], "dist/index.js");
        let z = &e["node_modules/zod"];
        assert!(z.optional && z.peer && z.peer_dependencies_meta["x"].optional);
        assert!(z.has_install_script && !s.has_install_script);
        assert_eq!(
            (z.os.as_slice(), z.cpu.as_slice()),
            (
                ["linux".to_string()].as_slice(),
                ["arm64".to_string()].as_slice()
            )
        );

        let local: BTreeMap<String, PathBuf> = [(
            "node_modules/zod".to_string(),
            PathBuf::from("/cache/sha256/abc"),
        )]
        .into();
        let back = rebuilt_lock("@m/server", "2.2.1", &BTreeMap::new(), &e, &local);
        assert_eq!(back["lockfileVersion"], 3);
        assert_eq!(back["packages"][""]["dependencies"]["@m/server"], "2.2.1");
        let z = &back["packages"]["node_modules/zod"];
        assert_eq!(z["resolved"], "file:/cache/sha256/abc");
        assert_eq!(z["peerDependenciesMeta"]["x"]["optional"], true);
        assert_eq!(z["integrity"], "sha512-BBBB");
        // Without a local file the registry URL stays (npm would then refuse offline).
        assert_eq!(
            back["packages"]["node_modules/@m/server"]["resolved"],
            "https://registry.npmjs.org/@m/server/-/server-2.2.1.tgz"
        );
        // The entries survive the trip through the Canfile's TOML.
        let lock = Lock {
            npm: e.clone(),
            ..Lock::default()
        };
        #[derive(serde::Serialize, serde::Deserialize)]
        struct G {
            lock: Lock,
        }
        let text = toml::to_string(&G { lock: lock.clone() }).expect("toml");
        assert!(text.contains("peerDependenciesMeta"), "{text}");
        let again: G = toml::from_str(&text).expect("parse");
        assert_eq!(again.lock, lock);
    }

    #[test]
    fn unsafe_or_unpinned_lockfiles_are_refused() {
        let bad = |edit: &dyn Fn(&mut Value)| {
            let mut v: Value = serde_json::from_str(LOCK).expect("json");
            edit(&mut v);
            npm_entries(&v).expect_err("refused")
        };
        let p = |v: &mut Value| v["packages"].as_object_mut().expect("obj").clone();
        let e = bad(&|v| {
            let mut ps = p(v);
            let z = ps.remove("node_modules/zod").expect("zod");
            ps.insert("node_modules/../../etc".into(), z);
            v["packages"] = ps.into();
        });
        assert!(e.contains("not a node_modules path"), "{e}");
        let e = bad(&|v| v["packages"]["node_modules/zod"]["link"] = true.into());
        assert!(e.contains("is a link"), "{e}");
        let e = bad(&|v| v["packages"]["node_modules/zod"]["resolved"] = "git+ssh://x".into());
        assert!(e.contains("not an https:// package source"), "{e}");
        let e = bad(&|v| v["packages"]["node_modules/zod"]["integrity"] = "sha1-x".into());
        assert!(e.contains("no sha512 integrity"), "{e}");
        let e = bad(&|v| {
            v["packages"]["node_modules/zod"]
                .as_object_mut()
                .expect("obj")
                .remove("version");
        });
        assert!(e.contains("has no version"), "{e}");
        let e = bad(&|v| {
            v.as_object_mut().expect("obj").remove("packages");
        });
        assert!(e.contains("has no `packages`"), "{e}");
        for k in ["node_modules/a", "node_modules/@s/b/node_modules/c"] {
            assert!(valid_key(k), "{k}");
        }
        for k in [
            "a",
            "node_modules/./a",
            "/node_modules/a",
            "node_modules\\a",
        ] {
            assert!(!valid_key(k), "{k}");
        }
    }

    #[test]
    fn sbom_packages_name_node_and_every_npm_package() {
        let json: Value = serde_json::from_str(LOCK).expect("json");
        let lock = Lock {
            runtime: [(
                "arm64".to_string(),
                Pinned {
                    url: "https://nodejs.org/x.tar.xz".into(),
                    sha256: "0".repeat(64),
                },
            )]
            .into(),
            npm: npm_entries(&json).expect("entries"),
            ..Lock::default()
        };
        let p = sbom_packages(&lock, "24.22.3", "arm64", "opt/can/m");
        assert_eq!(
            p[0].purl,
            "pkg:generic/node@24.22.3?download_url=https://nodejs.org/x.tar.xz"
        );
        assert_eq!(p[0].prefix, "opt/can/m/bin/node");
        let s = p.iter().find(|x| x.name == "@m/server").expect("server");
        assert_eq!(s.purl, "pkg:npm/%40m/server@2.2.1");
        assert_eq!(s.prefix, "opt/can/m/app/node_modules/@m/server");
        assert_eq!(s.license.as_deref(), Some("MIT"));
    }

    #[test]
    fn node_names_its_builds_its_own_way() {
        assert_eq!(
            tarball_url("24.22.3", "amd64"),
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz"
        );
        assert_eq!(top_dir("24.22.3", "arm64"), "node-v24.22.3-linux-arm64");
        assert_eq!(
            tarball_url("24.22.3", super::super::canfile::DARWIN),
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-darwin-arm64.tar.xz"
        );
        let m = npm_manifest(Path::new("/t"), &[Path::new("/w")], Path::new("/h"), true);
        assert!(
            m.contains("network = true") && m.contains("/etc/resolv.conf"),
            "{m}"
        );
        let m = npm_manifest(Path::new("/t"), &[Path::new("/w")], Path::new("/h"), false);
        assert!(
            m.contains("network = false") && !m.contains("resolv.conf"),
            "{m}"
        );
        assert_eq!(
            package_json("@m/s", "1.0.0", &BTreeMap::new())["dependencies"]["@m/s"],
            "1.0.0"
        );
        assert!(
            package_json("@m/s", "1.0.0", &BTreeMap::new())
                .get("overrides")
                .is_none()
        );
    }

    #[test]
    fn overrides_go_to_npm_and_must_match_the_tree() {
        let o = BTreeMap::from([("zod".to_string(), "3.25.77".to_string())]);
        // npm resolves (--lock) and installs (npm ci) with the same overrides.
        assert_eq!(
            package_json("@m/s", "1.0.0", &o)["overrides"]["zod"],
            "3.25.77"
        );
        let root =
            &rebuilt_lock("@m/s", "1.0.0", &o, &BTreeMap::new(), &BTreeMap::new())["packages"][""];
        assert_eq!(root["overrides"]["zod"], "3.25.77");
        assert!(
            rebuilt_lock(
                "@m/s",
                "1.0.0",
                &BTreeMap::new(),
                &BTreeMap::new(),
                &BTreeMap::new()
            )["packages"][""]
                .get("overrides")
                .is_none()
        );
        let pkg = |v: &str| NpmPackage {
            version: v.into(),
            ..NpmPackage::default()
        };
        // Nested copies count, by the last path element.
        let tree = BTreeMap::from([
            ("node_modules/@m/s".to_string(), pkg("1.0.0")),
            (
                "node_modules/@m/s/node_modules/zod".to_string(),
                pkg("3.25.77"),
            ),
        ]);
        assert!(check_overrides(&o, &tree).is_ok());
        assert!(check_overrides(&BTreeMap::new(), &tree).is_ok());
        // Not in the tree at that version, or not at all: stale, refused.
        for stale in [("zod", "3.25.78"), ("left-pad", "1.3.0")] {
            let o = BTreeMap::from([(stale.0.to_string(), stale.1.to_string())]);
            let e = check_overrides(&o, &tree).expect_err("stale");
            assert!(
                e.contains(&format!("{}@{} matches nothing", stale.0, stale.1)),
                "{e}"
            );
        }
        // A name that only ends like another package's isn't it.
        let o = BTreeMap::from([("s".to_string(), "1.0.0".to_string())]);
        assert!(check_overrides(&o, &tree).is_err());
    }

    #[test]
    fn copyleft_npm_packages_point_to_their_tarball() {
        let json: Value = serde_json::from_str(LOCK).expect("json");
        let mut entries = npm_entries(&json).expect("entries");
        let (key, first) = entries.iter_mut().next().expect("a package");
        let key = key.clone();
        first.license = Some("LGPL-3.0-or-later".into());
        let resolved = first.resolved.clone();
        let asked = std::cell::RefCell::new(Vec::new());
        npm_sources(
            &|url: &str| {
                asked.borrow_mut().push(url.to_string());
                Ok("7".repeat(64))
            },
            &mut entries,
        )
        .expect("sources");
        // The copyleft one, and zod, whose lockfile entry names no license.
        let zod = "https://registry.npmjs.org/zod/-/zod-4.2.1.tgz".to_string();
        assert_eq!(*asked.borrow(), [resolved.clone(), zod.clone()]);
        let s = entries[&key].source.clone().expect("source");
        assert_eq!((s.url, s.sha256), (resolved.clone(), "7".repeat(64)));
        assert_eq!(
            entries["node_modules/zod"]
                .source
                .as_ref()
                .expect("source")
                .url,
            zod
        );
        // A permissive license: no source.
        {
            let z = entries.get_mut("node_modules/zod").expect("zod");
            z.license = Some("MIT".into());
            z.source = None;
        }
        npm_sources(&|_: &str| Ok("7".repeat(64)), &mut entries).expect("sources");
        assert!(entries["node_modules/zod"].source.is_none());

        // The SBOM points to it; npm's own lockfile doesn't carry it.
        let lock = Lock {
            npm: entries.clone(),
            ..Lock::default()
        };
        let p = sbom_packages(&lock, "24.22.3", "arm64", "opt/can/m");
        let name = key.rsplit("node_modules/").next().expect("name");
        let pkg = p.iter().find(|x| x.name == name).expect("package");
        assert_eq!(pkg.sources.len(), 1);
        let rebuilt = rebuilt_lock("x", "1", &BTreeMap::new(), &entries, &BTreeMap::new());
        assert!(
            rebuilt["packages"][&key].get("source").is_none(),
            "{rebuilt}"
        );
        assert_eq!(rebuilt["packages"][&key]["license"], "LGPL-3.0-or-later");

        let err = npm_sources(&|url: &str| Err(format!("{url}: HTTP 404")), &mut entries)
            .expect_err("download fails");
        assert!(err.contains("HTTP 404"), "{err}");
    }
}
