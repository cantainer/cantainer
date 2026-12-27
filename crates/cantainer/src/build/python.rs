//! The `python` preset (docs/reference/canfile.md §5): python-build-standalone's CPython and a PyPI
//! package's tree of wheels.
//!
//! - **`--lock`** pins the CPython archive of every architecture (checked against the release's
//!   `SHA256SUMS`) and resolves the package's tree with pip (`install --dry-run --report`),
//!   once per architecture, so each gets its own native wheels. pip runs inside a cant with the
//!   network but not `~`. Wheels only: a source distribution would run code to build.
//! - **A build** downloads every wheel of this architecture, checks its SHA-256, and installs
//!   them with pip (`--no-index --no-deps`) inside a cant with no network, into the
//!   interpreter's own `site-packages`. Everything is compiled to `.pyc` at build time, with
//!   hash-based invalidation and can paths, so builds are reproducible and nothing is written
//!   at run time. The entrypoint is `python3.X -s -P -B -m <run>`, with `PYTHONHOME` set to the
//!   can's own CPython (it can't find itself through a can's loader).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cant_registry::fetch::Expect;
use serde_json::Value;

use super::archive::{self, Compression, Kind};
use super::canfile::{Bundled, Lock, Pinned, Recipe, SourceFile, Wheel, is_darwin, python_minor};
use super::make::{Env, Staged, check_listed, run_in_cant};

const RESOLVER: &str =
    r#""/etc/nsswitch.conf", "/etc/hosts", "/etc/resolv.conf", "/etc/host.conf", "/etc/gai.conf""#;

/// python-build-standalone's name for a lock key's platform.
fn triple(arch: &str) -> Result<&'static str, String> {
    match arch {
        "amd64" => Ok("x86_64-unknown-linux-gnu"),
        "arm64" => Ok("aarch64-unknown-linux-gnu"),
        super::canfile::DARWIN => Ok("aarch64-apple-darwin"),
        other => Err(format!("python-build-standalone has no build for {other}")),
    }
}

/// The machine name in manylinux wheel tags.
fn machine(arch: &str) -> Result<&'static str, String> {
    match arch {
        "amd64" => Ok("x86_64"),
        "arm64" => Ok("aarch64"),
        other => Err(format!("no wheels for {other}")),
    }
}

pub fn tarball_url(version: &str, build: &str, arch: &str) -> Result<String, String> {
    Ok(format!(
        "https://github.com/astral-sh/python-build-standalone/releases/download/{build}/\
         cpython-{version}+{build}-{}-install_only_stripped.tar.gz",
        triple(arch)?
    ))
}

/// The oldest macOS a darwin can's wheels may need: the oldest `cant` runs on.
const MACOS_MAJOR: u32 = 14;

/// pip's options to pick wheels for lock key `arch` (Linux: glibc up to the base's 2.41;
/// darwin: macOS 11 to [`MACOS_MAJOR`], arm64 or universal2), CPython `version`.
fn platform_args(arch: &str, version: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    if is_darwin(arch) {
        for major in 11..=MACOS_MAJOR {
            for m in ["arm64", "universal2"] {
                out.push("--platform".into());
                out.push(format!("macosx_{major}_0_{m}"));
            }
        }
    } else {
        let m = machine(arch)?;
        for tag in ["manylinux1", "manylinux2010", "manylinux2014"] {
            out.push("--platform".into());
            out.push(format!("{tag}_{m}"));
        }
        for minor in 5..=41 {
            out.push("--platform".into());
            out.push(format!("manylinux_2_{minor}_{m}"));
        }
    }
    let short = python_minor(version).replace('.', "");
    out.extend([
        "--python-version".into(),
        python_minor(version),
        "--implementation".into(),
        "cp".into(),
        "--abi".into(),
        format!("cp{short}"),
        "--abi".into(),
        "abi3".into(),
        "--abi".into(),
        "none".into(),
        "--only-binary=:all:".into(),
    ]);
    Ok(out)
}

/// This machine's CPython of the Canfile's build, which runs pip and compileall: the lock's,
/// or, when the Canfile doesn't build for this machine (no `[build.darwin]`, locked on a Mac),
/// fetched and checked against the build's SHA256SUMS, for `--lock` only (never pinned).
/// `here` is [`super::make::tools_key`].
fn own_cpython(
    py: &str,
    build: &str,
    runtime: &BTreeMap<String, Pinned>,
    here: &str,
    env: &Env,
) -> Result<Pinned, String> {
    if let Some(p) = runtime.get(here) {
        return Ok(p.clone());
    }
    let sums_url = format!(
        "https://github.com/astral-sh/python-build-standalone/releases/download/{build}/SHA256SUMS"
    );
    let sums = env.fetch(&sums_url, &Expect::Anything)?;
    let sums = std::fs::read_to_string(&sums.path).map_err(|e| format!("{sums_url}: {e}"))?;
    let url = tarball_url(py, build, here)?;
    let got = env.fetch(&url, &Expect::Anything)?;
    check_listed(&sums, &url, &got.sha256).map_err(|e| format!("{sums_url}: {e}"))?;
    Ok(Pinned {
        url,
        sha256: got.sha256,
    })
}

/// Pins CPython for every architecture and resolves the package's wheels for each.
pub fn lock(
    r: &Recipe,
    package: &str,
    version: &str,
    py: &str,
    build: &str,
    env: &Env,
) -> Result<Lock, String> {
    let sums_url = format!(
        "https://github.com/astral-sh/python-build-standalone/releases/download/{build}/SHA256SUMS"
    );
    let sums = env.fetch(&sums_url, &Expect::Anything)?;
    let sums = std::fs::read_to_string(&sums.path).map_err(|e| format!("{sums_url}: {e}"))?;
    let mut runtime = BTreeMap::new();
    let targets = r.targets();
    for a in &targets {
        let url = tarball_url(py, build, a)?;
        let got = env.fetch(&url, &Expect::Anything)?;
        check_listed(&sums, &url, &got.sha256).map_err(|e| format!("{sums_url}: {e}"))?;
        runtime.insert(
            a.clone(),
            Pinned {
                url,
                sha256: got.sha256,
            },
        );
    }
    let bundled = lock_bundled(env, &r.canfile.name, py, build, &sums, &targets)?;
    let own = own_cpython(py, build, &runtime, &super::make::tools_key(), env)?;
    let tools = tools(env, py, &own)?;
    let staged = Staged::new(env, &r.canfile.name)?;
    let home = staged.root.join("home");
    std::fs::create_dir_all(&home).map_err(|e| format!("{}: {e}", home.display()))?;
    let mut pypi = BTreeMap::new();
    for a in &targets {
        let report = staged
            .root
            .join(format!("report-{}.json", a.replace('/', "-")));
        let mut args: Vec<String> = vec![
            "install".into(),
            "--dry-run".into(),
            "--ignore-installed".into(),
            "--quiet".into(),
            "--report".into(),
            report.to_string_lossy().into_owned(),
        ];
        args.extend(platform_args(a, py)?);
        args.extend(index_args());
        args.push(format!("{package}=={version}"));
        let manifest = pip_manifest(&tools, py, &[&staged.root], &home, true);
        let out = run_in_cant(&staged, "pip-resolve", &manifest, &args, &staged.root)?;
        if !out.status.success() {
            return Err(format!(
                "pip couldn't resolve {package}=={version} for {a} (wheels only): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text =
            std::fs::read_to_string(&report).map_err(|e| format!("pip wrote no report: {e}"))?;
        let json: Value = serde_json::from_str(&text).map_err(|e| format!("pip report: {e}"))?;
        pypi.insert(a.clone(), wheels(&json)?);
    }
    let fetch = |url: &str| {
        env.fetch(url, &Expect::Anything)
            .map(|got| (got.path, got.sha256))
    };
    wheel_sources(
        &fetch,
        &pypi_base(),
        crate::build::allow_file_urls(),
        &r.canfile.build.sources,
        &mut pypi,
    )?;
    Ok(Lock {
        runtime,
        pypi,
        bundled,
        ..Lock::default()
    })
}

/// The full build of the same CPython, whose `python/PYTHON.json` says which libraries each
/// module links (the `install_only` archives leave it out).
fn full_url(version: &str, build: &str, arch: &str) -> Result<String, String> {
    Ok(format!(
        "https://github.com/astral-sh/python-build-standalone/releases/download/{build}/\
         cpython-{version}+{build}-{}-pgo+lto-full.tar.zst",
        triple(arch)?
    ))
}

/// What python-build-standalone built this CPython from, for every architecture: its CPython
/// source and the libraries its modules link, each with the version, source URL, SHA-256 and
/// license its `pythonbuild/downloads.json` pins at the release's tag (design/CANS.md §8).
fn lock_bundled(
    env: &Env,
    name: &str,
    py: &str,
    build: &str,
    sums: &str,
    targets: &[String],
) -> Result<BTreeMap<String, BTreeMap<String, Bundled>>, String> {
    let downloads_url = format!(
        "https://raw.githubusercontent.com/astral-sh/python-build-standalone/{build}/pythonbuild/downloads.json"
    );
    let got = env.fetch(&downloads_url, &Expect::Anything)?;
    let text = std::fs::read_to_string(&got.path).map_err(|e| format!("{downloads_url}: {e}"))?;
    let downloads: Value =
        serde_json::from_str(&text).map_err(|e| format!("{downloads_url}: {e}"))?;
    let scratch = Staged::new(env, name)?;
    let mut out = BTreeMap::new();
    for a in targets {
        let url = full_url(py, build, a)?;
        let got = env.fetch(&url, &Expect::Anything)?;
        check_listed(sums, &url, &got.sha256).map_err(|e| format!("{url}: {e}"))?;
        let dest = scratch.root.join(format!("full-{}", a.replace('/', "-")));
        archive::unpack(&got.path, Kind::Tar(Compression::Zstd), None, &dest, |p| {
            p == "python/PYTHON.json"
        })?;
        let path = dest.join("python/PYTHON.json");
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{url}: PYTHON.json: {e}"))?;
        let info: Value =
            serde_json::from_str(&text).map_err(|e| format!("{url}: PYTHON.json: {e}"))?;
        out.insert(a.clone(), bundled(&info, &downloads, py)?);
    }
    Ok(out)
}

/// The sources behind a python-build-standalone CPython: `cpython` itself, and every library
/// a module links that `downloads.json` names (by its `library_names`); system libraries
/// (`libc`, `libm`, …) match no entry.
fn bundled(info: &Value, downloads: &Value, py: &str) -> Result<BTreeMap<String, Bundled>, String> {
    let entry = |key: &str| -> Result<Bundled, String> {
        let e = &downloads[key];
        let field = |f: &str| {
            e[f].as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("downloads.json: {key} has no {f}"))
        };
        let licenses: Vec<&str> = e["licenses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        Ok(Bundled {
            version: field("version")?,
            url: field("url")?,
            sha256: field("sha256")?,
            license: (!licenses.is_empty()).then(|| licenses.join(" AND ")),
        })
    };
    let mut out = BTreeMap::new();
    out.insert(
        "cpython".to_string(),
        entry(&format!("cpython-{}", python_minor(py)))?,
    );
    let mut links: Vec<&str> = Vec::new();
    let build_info = &info["build_info"];
    for l in build_info["core"]["links"].as_array().into_iter().flatten() {
        links.extend(l["name"].as_str());
    }
    for variants in build_info["extensions"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, v)| v)
    {
        // The variant this build has: "default", else the first listed.
        let all = variants.as_array().map(Vec::as_slice).unwrap_or_default();
        let chosen = all
            .iter()
            .find(|v| v["variant"] == "default")
            .or(all.first());
        for l in chosen
            .and_then(|v| v["links"].as_array())
            .into_iter()
            .flatten()
        {
            links.extend(l["name"].as_str());
        }
    }
    for (key, e) in downloads.as_object().into_iter().flatten() {
        let names: Vec<&str> = e["library_names"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if names.iter().any(|n| links.contains(n)) {
            out.insert(key.clone(), entry(key)?);
        }
    }
    Ok(out)
}

/// Debug builds can resolve from a local index (`CANT_BUILD_PYPI_FIND_LINKS`, a directory of
/// wheels), so tests don't need the network; a released `cant` always uses PyPI.
fn index_args() -> Vec<String> {
    match std::env::var("CANT_BUILD_PYPI_FIND_LINKS") {
        Ok(dir) if cfg!(debug_assertions) && !dir.is_empty() => {
            vec!["--no-index".into(), "--find-links".into(), dir]
        }
        _ => Vec::new(),
    }
}

/// The `[lock.pypi.<arch>]` entries of a pip report: every wheel, https only, by SHA-256.
pub fn wheels(report: &Value) -> Result<BTreeMap<String, Wheel>, String> {
    let install = report
        .get("install")
        .and_then(Value::as_array)
        .ok_or("pip report: no `install` list")?;
    let mut out = BTreeMap::new();
    for item in install {
        let meta = &item["metadata"];
        let name = meta["name"]
            .as_str()
            .ok_or("pip report: a package without a name")?;
        let version = meta["version"]
            .as_str()
            .ok_or_else(|| format!("pip report: {name} has no version"))?;
        let info = &item["download_info"];
        let url = info["url"]
            .as_str()
            .ok_or_else(|| format!("pip report: {name} has no URL"))?;
        let file_url = url.starts_with("file://") && cfg!(debug_assertions);
        if !url.starts_with("https://") && !file_url {
            return Err(format!(
                "{name} {version} doesn't come from an https URL: {url}"
            ));
        }
        if !url.ends_with(".whl") {
            return Err(format!(
                "{name} {version} has no wheel for this platform, only a source distribution \
                 (building one runs its code, so cant build doesn't)"
            ));
        }
        let sha256 = info["archive_info"]["hashes"]["sha256"]
            .as_str()
            .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| format!("pip report: {name} has no SHA-256"))?;
        out.insert(
            name.to_string(),
            Wheel {
                version: version.into(),
                url: url.into(),
                sha256: sha256.to_ascii_lowercase(),
                license: license(meta),
                source: None,
            },
        );
    }
    Ok(out)
}

/// Debug builds can read PyPI's JSON API from elsewhere (`CANT_BUILD_PYPI_JSON`, a base URL
/// such as `file:///…`), so tests don't need the network; a released `cant` always asks PyPI.
fn pypi_base() -> String {
    super::service_base("CANT_BUILD_PYPI_JSON", "https://pypi.org")
}

/// A release's source distribution in PyPI's JSON for it (`/pypi/<name>/<version>/json`):
/// its URL and SHA-256, if it has one.
fn sdist(release: &Value) -> Option<(String, String)> {
    release["urls"].as_array()?.iter().find_map(|u| {
        (u["packagetype"].as_str() == Some("sdist")).then_some(())?;
        let url = u["url"].as_str()?;
        let sha = u["digests"]["sha256"].as_str()?;
        Some((url.to_string(), sha.to_ascii_lowercase()))
    })
}

/// A release's JSON on PyPI (`/pypi/<project>/<version>/json`).
fn release_json(fetch: Fetch, base: &str, project: &str, version: &str) -> Result<Value, String> {
    let url = format!("{base}/pypi/{project}/{version}/json");
    let (path, _) = fetch(&url)?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{url}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{url}: {e}"))
}

/// A source distribution PyPI lists, downloaded and checked against the SHA-256 it gives.
fn pinned_sdist(
    fetch: Fetch,
    allow_file_urls: bool,
    project: &str,
    (sdist_url, want): (String, String),
) -> Result<SourceFile, String> {
    let https =
        sdist_url.starts_with("https://") || (allow_file_urls && sdist_url.starts_with("file:///"));
    if !https {
        return Err(format!(
            "the source of {project} isn't on https: {sdist_url}"
        ));
    }
    let (_, got) = fetch(&sdist_url)?;
    if got != want {
        return Err(format!("{sdist_url}: SHA-256 {got} but PyPI lists {want}"));
    }
    Ok(SourceFile {
        url: sdist_url,
        sha256: want,
    })
}

/// Where a copyleft (or unknown-license) wheel's source is (design/CANS.md §8): its source
/// distribution on PyPI, downloaded and checked against the SHA-256 PyPI gives; or, when PyPI
/// has none, the wheel itself if it is pure Python (`-none-any.whl`: its files are the source).
/// With `from` (`[build.sources]`), the source distribution of that other PyPI project at the
/// same version, and nothing else: `psycopg-binary`'s wheels are built from `psycopg-c`'s.
fn wheel_source(
    fetch: Fetch,
    base: &str,
    allow_file_urls: bool,
    name: &str,
    from: Option<&str>,
    w: &Wheel,
) -> Result<SourceFile, String> {
    let license = || match w.license.as_deref() {
        Some(l) => format!("copyleft ({l})"),
        None => "unknown (its metadata names no SPDX license)".to_string(),
    };
    if let Some(project) = from {
        let release = release_json(fetch, base, project, &w.version)?;
        return match sdist(&release) {
            Some(found) => pinned_sdist(fetch, allow_file_urls, project, found),
            None => Err(format!(
                "build.sources: {name}'s source is {project}'s, but PyPI has no source \
                 distribution of {project} {}",
                w.version
            )),
        };
    }
    let release = release_json(fetch, base, name, &w.version)?;
    match sdist(&release) {
        Some(found) => pinned_sdist(fetch, allow_file_urls, name, found),
        None if w.url.ends_with("-none-any.whl") => Ok(SourceFile {
            url: w.url.clone(),
            sha256: w.sha256.clone(),
        }),
        None => Err(format!(
            "{name} {}: its license is {}, so its source must be pinned, but PyPI has no \
             source distribution for it and its wheel isn't pure Python (if another PyPI \
             project's source distribution is its source, name it in [build.sources])",
            w.version,
            license()
        )),
    }
}

/// A PyPI name as PEP 503 compares them: lowercase, each run of `-`, `_` and `.` one `-`.
fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// Downloads a URL (to the build cache): the file and its SHA-256.
type Fetch<'a> = &'a dyn Fn(&str) -> Result<(PathBuf, String), String>;

/// Pins the source of every wheel whose license is copyleft or unknown
/// ([`cant_pack::sbom::needs_source`]), each release looked up once for all architectures.
/// `sources` is `[build.sources]`: packages whose source is another project's source
/// distribution. Each must name such a wheel, or it is refused as stale.
fn wheel_sources(
    fetch: Fetch,
    base: &str,
    allow_file_urls: bool,
    sources: &BTreeMap<String, String>,
    pypi: &mut BTreeMap<String, BTreeMap<String, Wheel>>,
) -> Result<(), String> {
    let mut known: BTreeMap<(String, String), SourceFile> = BTreeMap::new();
    let mut used = std::collections::BTreeSet::new();
    for wheels in pypi.values_mut() {
        for (name, w) in wheels.iter_mut() {
            if !cant_pack::sbom::needs_source(w.license.as_deref()) {
                continue;
            }
            let from = sources
                .iter()
                .find(|(k, _)| pep503(k) == pep503(name))
                .map(|(k, v)| {
                    used.insert(k.clone());
                    v.as_str()
                });
            let key = (name.clone(), w.version.clone());
            let source = match known.get(&key) {
                Some(s) => s.clone(),
                None => {
                    let s = wheel_source(fetch, base, allow_file_urls, name, from, w)?;
                    known.insert(key, s.clone());
                    s
                }
            };
            w.source = Some(source);
        }
    }
    let stale: Vec<&str> = sources
        .keys()
        .filter(|k| !used.contains(*k))
        .map(String::as_str)
        .collect();
    if stale.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "build.sources: {} names no package whose source must be pinned (a copyleft or \
             unknown license) in the lock; remove it",
            stale.join(", ")
        ))
    }
}

/// A package's license as an SPDX expression, if its metadata gives one: `License-Expression`,
/// a `License` field that is a single SPDX-like identifier (`MIT`, `Apache-2.0`), or else its
/// one OSI trove classifier when that names exactly one license ([`classifier_license`]).
fn license(meta: &Value) -> Option<String> {
    if let Some(e) = meta["license_expression"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        return Some(e.to_string());
    }
    meta["license"]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() < 40
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        })
        .map(str::to_owned)
        .or_else(|| classifier_license(meta))
}

/// The SPDX id of a package's license classifier (`License :: OSI Approved :: MIT License`),
/// when it has exactly one and that one names a single license and version (the table, checked
/// against the trove-classifiers package). "BSD License", "Apache Software License", the PSF
/// and the GPL ones name no version or clause count: they stay unknown, so the source is
/// pinned (ARCHITECTURE.md, "Unknown licenses get their source pinned").
fn classifier_license(meta: &Value) -> Option<String> {
    const OSI: &[(&str, &str)] = &[
        ("MIT License", "MIT"),
        ("MIT No Attribution License (MIT-0)", "MIT-0"),
        ("ISC License (ISCL)", "ISC"),
        ("Mozilla Public License 2.0 (MPL 2.0)", "MPL-2.0"),
        ("The Unlicense (Unlicense)", "Unlicense"),
        ("Zero-Clause BSD (0BSD)", "0BSD"),
        ("zlib/libpng License", "Zlib"),
    ];
    let licenses: Vec<&str> = meta["classifier"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .filter(|c| c.starts_with("License ::"))
        .collect();
    let [one] = licenses.as_slice() else {
        return None;
    };
    let name = one.strip_prefix("License :: OSI Approved :: ")?;
    OSI.iter()
        .find(|(c, _)| *c == name)
        .map(|(_, id)| (*id).to_owned())
}

/// pip, run by this machine's pinned CPython, inside a cant: it may write `rw` and nothing else
/// (`chmod_by_path`, for the executable bit pip sets on the scripts it writes), and has the
/// network only when resolving. pip names the distribution in its user agent by
/// reading `/etc/*-release` files (its vendored `distro`); `UNIXCONFDIR` and `UNIXUSRLIBDIR`
/// point it at its own empty home instead, so it reads nothing of this machine.
fn pip_manifest(tools: &Path, py: &str, rw: &[&Path], home: &Path, network: bool) -> String {
    let rw: Vec<String> = rw.iter().map(|p| toml_path(p)).collect();
    let mut m = format!(
        "description = \"pip, for cant build\"\n[entrypoint]\npath = {}\n\
         args = [\"-s\", \"-P\", \"-m\", \"pip\", \"--disable-pip-version-check\", \"--no-cache-dir\", \"--no-input\"]\n\
         [env]\nset = {{ HOME = {home}, TMPDIR = {home}, PYTHONHOME = {pyhome}, \
         UNIXCONFDIR = {home}, UNIXUSRLIBDIR = {home} }}\n\
         [capabilities]\nnetwork = {network}\nchmod_by_path = true\nfs.rw = [{}]\nfs.ro = [{}",
        toml_path(&tools.join(format!("bin/python{}", python_minor(py)))),
        rw.join(", "),
        toml_path(tools),
        home = toml_path(home),
        pyhome = toml_path(tools),
    );
    if network {
        m.push_str(&format!(", {RESOLVER}"));
    }
    if let Ok(dir) = std::env::var("CANT_BUILD_PYPI_FIND_LINKS")
        && cfg!(debug_assertions)
        && !dir.is_empty()
    {
        m.push_str(&format!(", {}", toml_path(Path::new(&dir))));
        // pip guesses a local file's type with Python's mimetypes, which opens every MIME
        // table it finds on this list; a denied one that exists ends pip.
        for t in MIME_TABLES {
            m.push_str(&format!(", {}", toml_path(Path::new(t))));
        }
    }
    m.push_str("]\n");
    m
}

/// Python's `mimetypes.knownfiles`: the MIME tables it reads where they exist.
const MIME_TABLES: [&str; 8] = [
    "/etc/mime.types",
    "/etc/httpd/mime.types",
    "/etc/httpd/conf/mime.types",
    "/etc/apache/mime.types",
    "/etc/apache2/mime.types",
    "/usr/local/etc/httpd/conf/mime.types",
    "/usr/local/lib/netscape/mime.types",
    "/usr/local/etc/mime.types",
];

fn toml_path(p: &Path) -> String {
    toml::Value::String(p.to_string_lossy().into_owned()).to_string()
}

/// This machine's CPython for running pip and compileall, unpacked once per pinned archive:
/// the interpreter and its library tree, pip included (the archive's symlinks are left out).
fn tools(env: &Env, py: &str, pinned: &Pinned) -> Result<PathBuf, String> {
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
    let minor = python_minor(py);
    archive::unpack(
        &got.path,
        Kind::Tar(Compression::Gzip),
        Some("python"),
        &tmp,
        |p| p == format!("bin/python{minor}") || p.starts_with(&format!("lib/python{minor}/")),
    )?;
    std::fs::write(tmp.join("complete"), b"").map_err(|e| format!("{}: {e}", tmp.display()))?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&tmp, &dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// Parts of the CPython archive a can never needs: Tcl/Tk and the GUI modules, the test suite,
/// headers and build files, the shared libpython (the interpreter has it built in), and pip
/// with the scripts that point at the build machine's paths. Paths are under `python/`.
fn runtime_wanted(path: &str, minor: &str) -> bool {
    let lib = format!("lib/python{minor}/");
    let dropped_lib = [
        "test/",
        "idlelib/",
        "tkinter/",
        "turtledemo/",
        "ensurepip/",
        "lib2to3/",
        "config-",
        "site-packages/pip",
    ];
    if let Some(rest) = path.strip_prefix(&lib) {
        return !dropped_lib.iter().any(|d| rest.starts_with(d))
            && !rest.starts_with("lib-dynload/_tkinter");
    }
    if let Some(rest) = path.strip_prefix("bin/") {
        return rest == format!("python{minor}");
    }
    if let Some(rest) = path.strip_prefix("lib/") {
        // Only the standard library tree: no libpython*.so, libtcl, tk, itcl, pkgconfig.
        return rest.starts_with(&format!("python{minor}/"));
    }
    false // include/, share/
}

/// Downloads this architecture's wheels (each checked against its SHA-256) and installs them
/// into `target` with pip, offline, inside a cant that may write only `target` and its own
/// scratch directory in the staging root.
/// For another architecture pip is told its platform, so it unpacks the right wheels.
fn install_wheels(
    lock: &Lock,
    py: &str,
    arch: &str,
    env: &Env,
    tools: &Path,
    staged: &Staged,
    target: &Path,
) -> Result<(), String> {
    let scratch = staged.root.join("pip");
    let scratch = scratch.as_path();
    let wheels = lock
        .pypi
        .get(arch)
        .ok_or_else(|| format!("the lock has no wheels for {arch}; remake it with --lock"))?;
    let dir = scratch.join(format!("wheels-{}", arch.replace('/', "-")));
    let home = scratch.join("home");
    for d in [&dir, &home, &target.to_path_buf()] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let mut files = Vec::new();
    for (name, w) in wheels {
        let got = env.fetch(&w.url, &Expect::Sha256(w.sha256.clone()))?;
        // pip reads the wheel's tags from its file name.
        let file = w.url.rsplit('/').next().unwrap_or(name);
        let at = dir.join(file);
        if std::fs::hard_link(&got.path, &at).is_err() {
            std::fs::copy(&got.path, &at).map_err(|e| format!("{}: {e}", at.display()))?;
        }
        files.push(at.to_string_lossy().into_owned());
    }
    let mut args: Vec<String> = vec![
        "install".into(),
        "--no-index".into(),
        "--no-deps".into(),
        "--no-compile".into(),
        "--ignore-installed".into(),
        "--target".into(),
        target.to_string_lossy().into_owned(),
    ];
    args.extend(platform_args(arch, py)?);
    args.extend(files);
    let manifest = pip_manifest(tools, py, &[target, &home], &home, false)
        .replace("fs.ro = [", &format!("fs.ro = [{}, ", toml_path(&dir)));
    let out = run_in_cant(staged, "pip-install", &manifest, &args, scratch)?;
    if !out.status.success() {
        return Err(format!(
            "pip couldn't install the wheels for {arch}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // Scripts pip wrote point at this machine's paths; the can runs `python -m` instead.
    let _ = std::fs::remove_dir_all(target.join("bin"));
    forget_this_machine(target)
}

/// Removes what pip records about this machine, which differs from one machine (or
/// temporary directory) to the next and so made Python cans unreproducible: PEP 610's
/// `direct_url.json` (the path of the wheel in this build's scratch directory) and, from
/// `RECORD`, its line and those of the scripts pip wrote to `bin/` (removed above: their first
/// line names this machine's Python). Found when a Mac and Linux built different cans (12.13).
fn forget_this_machine(site: &Path) -> Result<(), String> {
    let rd = std::fs::read_dir(site).map_err(|e| format!("{}: {e}", site.display()))?;
    for e in rd.filter_map(Result::ok) {
        let dir = e.path();
        if dir.extension().is_none_or(|x| x != "dist-info") {
            continue;
        }
        let url = dir.join("direct_url.json");
        if url.is_file() {
            std::fs::remove_file(&url).map_err(|e| format!("{}: {e}", url.display()))?;
        }
        let record = dir.join("RECORD");
        let Ok(text) = std::fs::read_to_string(&record) else {
            continue;
        };
        let url_line = format!("{}/direct_url.json", e.file_name().to_string_lossy());
        let gone = |path: &str| {
            path == url_line || path.trim_start_matches("../").split('/').next() == Some("bin")
        };
        let kept: String = text
            .lines()
            .filter(|l| !gone(l.split(',').next().unwrap_or("")))
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(&record, kept).map_err(|e| format!("{}: {e}", record.display()))?;
    }
    Ok(())
}

/// Every ELF file under `dir` that the can keeps: `dir` is `in_can` in the can, and a file
/// whose path there matches one of `exclude` (`[build] exclude`) is dropped from the can, so
/// it needs no libraries.
fn elfs_under(dir: &Path, in_can: &str, exclude: &[String]) -> Result<Vec<PathBuf>, String> {
    Ok(archive::walk(dir)?
        .into_iter()
        .filter(|rel| {
            let path = format!("{}/{}", in_can.trim_end_matches('/'), rel.display());
            !super::make::excluded(exclude, &path)
        })
        .map(|rel| dir.join(rel))
        .filter(|p| super::make::elf_header(p).is_some())
        .collect())
}

/// For `--lock`: the interpreter and every native extension of `arch` (CPython's own and the
/// wheels'), unpacked under `dest` as the can has them (`python/`, the wheels in its
/// `site-packages`), so their system libraries can be pinned. Files `[build] exclude` drops
/// aren't returned.
pub fn lock_elfs(
    r: &Recipe,
    lock: &Lock,
    py: &str,
    arch: &str,
    env: &Env,
    dest: &Path,
) -> Result<Vec<PathBuf>, String> {
    let pinned = &lock.runtime[arch];
    let got = env.fetch(&pinned.url, &Expect::Sha256(pinned.sha256.clone()))?;
    let minor = python_minor(py);
    let python = dest.join("python");
    archive::unpack(
        &got.path,
        Kind::Tar(Compression::Gzip),
        Some("python"),
        &python,
        |p| runtime_wanted(p, &minor),
    )?;
    let super::canfile::Runtime::Python { build, .. } = &r.runtime else {
        return Err("lock_elfs: not a python recipe".into());
    };
    let own = own_cpython(py, build, &lock.runtime, &super::make::tools_key(), env)?;
    let tools = tools(env, py, &own)?;
    let staged = Staged::new(env, &r.canfile.name)?;
    let site = python.join(format!("lib/python{minor}/site-packages"));
    install_wheels(lock, py, arch, env, &tools, &staged, &site)?;
    let in_can = format!("{}/python", super::canfile::stage_dir(&r.canfile.name));
    elfs_under(&python, &in_can, &r.canfile.build.exclude)
}

/// Stages CPython and the package's wheels for `arch` under `staged.app`: `python/`, with the
/// wheels in its `site-packages`, everything compiled to `.pyc`.
pub fn stage(
    r: &Recipe,
    lock: &Lock,
    py: &str,
    arch: &str,
    env: &Env,
    staged: &Staged,
) -> Result<(), String> {
    let pinned = lock
        .runtime
        .get(arch)
        .ok_or_else(|| format!("the lock has no CPython for {arch}; remake it with --lock"))?;
    let got = env.fetch(&pinned.url, &Expect::Sha256(pinned.sha256.clone()))?;
    let minor = python_minor(py);
    let python = staged.app.join("python");
    archive::unpack(
        &got.path,
        Kind::Tar(Compression::Gzip),
        Some("python"),
        &python,
        |p| runtime_wanted(p, &minor),
    )?;
    // pip and compileall run on this machine's CPython of the same build: bytecode is the
    // same on every platform of one CPython version, so a darwin can gets it too.
    let here = super::make::tools_key();
    let host = lock
        .runtime
        .get(&here)
        .ok_or_else(|| format!("the lock has no CPython for {here}; remake it with --lock"))?;
    let tools = tools(env, py, host)?;
    let site = python.join(format!("lib/python{minor}/site-packages"));
    install_wheels(lock, py, arch, env, &tools, staged, &site)?;

    let run = &r.canfile.build.run;
    // The Canfile's check refused any other `run`; a module name is the only other reading.
    let (module, function) = super::canfile::python_run(run).unwrap_or((run, None));
    let path = module.replace('.', "/");
    let found = match function {
        // `python -m`: a package with __main__.py, or a module file.
        None => site.join(&path).join("__main__.py").is_file(),
        // An entry point: the module is imported, a package or a file.
        Some(_) => site.join(&path).join("__init__.py").is_file(),
    } || site.join(format!("{path}.py")).is_file();
    if !found {
        return Err(match function {
            None => {
                format!("the package has no module `{run}` to run with `python -m` (build.run)")
            }
            Some(_) => format!(
                "the package has no module `{module}` for the entry point `{run}` (build.run)"
            ),
        });
    }

    // Bytecode for everything, as the can will see it: paths inside the can, and hashes
    // instead of times (reproducible, and valid without writing anything at run time).
    let lib = python.join(format!("lib/python{minor}"));
    let in_can = Path::new("/").join(
        staged
            .app
            .strip_prefix(&staged.root)
            .map_err(|_| "staging layout".to_string())?,
    );
    let body = format!(
        "description = \"compileall, for cant build\"\n[entrypoint]\npath = {}\n\
         [env]\nset = {{ SOURCE_DATE_EPOCH = \"0\", PYTHONHOME = {} }}\n\
         [capabilities]\nfs.ro = [{}]\nfs.rw = [{}]\n",
        toml_path(&tools.join(format!("bin/python{minor}"))),
        toml_path(&tools),
        toml_path(&tools),
        toml_path(&staged.app),
    );
    let args: Vec<String> = vec![
        "-s".into(),
        "-P".into(),
        "-m".into(),
        "compileall".into(),
        "-q".into(),
        "-j".into(),
        "1".into(),
        "--invalidation-mode".into(),
        "unchecked-hash".into(),
        "-s".into(),
        staged.app.to_string_lossy().into_owned(),
        "-p".into(),
        in_can.to_string_lossy().into_owned(),
        lib.to_string_lossy().into_owned(),
    ];
    let out = run_in_cant(staged, "compileall", &body, &args, &staged.root)?;
    if !out.status.success() {
        // A file that doesn't compile (a test fixture written for another version) is left as
        // source; the rest is compiled.
        staged.notes.borrow_mut().push(format!(
            "compileall: some files didn't compile: {}",
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .take(3)
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    Ok(())
}

/// Where the package's own files are (its license is looked for there): its `.dist-info`, and
/// the `licenses/` directory PEP 639 puts in it.
pub fn package_dirs(staged: &Staged, py: &str, package: &str, version: &str) -> Vec<PathBuf> {
    let site = staged.app.join(format!(
        "python/lib/python{}/site-packages",
        python_minor(py)
    ));
    let normalized = package.replace(['-', '.'], "_");
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&site) {
        for e in entries.filter_map(Result::ok) {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.eq_ignore_ascii_case(&format!("{normalized}-{version}.dist-info")) {
                out.push(e.path());
                out.push(e.path().join("licenses"));
            }
        }
    }
    out
}

/// The license file a wheel ships in its `.dist-info` directory, relative to it: under
/// `licenses/` (PEP 639), else beside `METADATA` (older wheels). LICENSE, LICENCE and COPYING
/// files come before a NOTICE, which only names a license; the first in name order wins.
fn wheel_license_file(dist_info: &Path) -> Option<String> {
    fn walk(dir: &Path, rel: &str, deep: bool, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            match e.file_type() {
                Ok(t) if t.is_dir() && deep => walk(&e.path(), &path, deep, out),
                Ok(t) if t.is_file() && super::canfile::is_license_name(&name) => out.push(path),
                _ => {}
            }
        }
    }
    let mut found = Vec::new();
    walk(&dist_info.join("licenses"), "licenses", true, &mut found);
    walk(dist_info, "", false, &mut found);
    let notice = |p: &String| {
        p.rsplit('/')
            .next()
            .is_some_and(|n| n.to_ascii_uppercase().starts_with("NOTICE"))
    };
    found
        .iter()
        .find(|p| !notice(p))
        .or_else(|| found.first())
        .cloned()
}

/// The SBOM's packages: CPython, and every wheel claiming exactly the files its `RECORD` lists
/// (`app_in_can` is `opt/can/<name>`).
pub fn sbom_packages(
    lock: &Lock,
    staged: &Staged,
    py: &str,
    build: &str,
    arch: &str,
    app_in_can: &str,
) -> Vec<cant_pack::sbom::SourcePackage> {
    let url = lock
        .runtime
        .get(arch)
        .map(|p| p.url.clone())
        .unwrap_or_default();
    let mut out = vec![cant_pack::sbom::SourcePackage {
        purl: format!("pkg:generic/cpython@{py}?download_url={url}"),
        name: "cpython".into(),
        version: format!("{py}+{build}"),
        license: Some("Python-2.0".into()),
        license_file: None,
        // The libraries its modules link, compiled in (the CPython source is the package
        // itself).
        embedded: lock
            .bundled
            .get(arch)
            .into_iter()
            .flatten()
            .filter(|(name, _)| *name != "cpython")
            .map(|(name, b)| cant_pack::sbom::Embedded {
                purl: format!("pkg:generic/{name}@{}?download_url={}", b.version, b.url),
                name: name.clone(),
                version: b.version.clone(),
                license: b.license.clone(),
                sources: vec![cant_pack::sbom::SourceRef {
                    url: b.url.clone(),
                    sha256: b.sha256.clone(),
                }],
            })
            .collect(),
        // CPython's own source, as python-build-standalone pins it.
        sources: lock
            .bundled
            .get(arch)
            .and_then(|b| b.get("cpython"))
            .map(|b| {
                vec![cant_pack::sbom::SourceRef {
                    url: b.url.clone(),
                    sha256: b.sha256.clone(),
                }]
            })
            .unwrap_or_default(),
        source_package: None,
        prefix: format!("{app_in_can}/python"),
    }];
    let minor = python_minor(py);
    let site_rel = format!("python/lib/python{minor}/site-packages");
    let site = staged.app.join(&site_rel);
    let Some(wheels) = lock.pypi.get(arch) else {
        return out;
    };
    let normalize = |s: &str| s.to_ascii_lowercase().replace(['-', '.'], "_");
    let Ok(entries) = std::fs::read_dir(&site) else {
        return out;
    };
    for e in entries.filter_map(Result::ok) {
        let dir = e.file_name().to_string_lossy().into_owned();
        let Some(stem) = dir.strip_suffix(".dist-info") else {
            continue;
        };
        let Some((name, _)) = stem.rsplit_once('-') else {
            continue;
        };
        let Some((wheel_name, w)) = wheels.iter().find(|(n, _)| normalize(n) == normalize(name))
        else {
            continue;
        };
        let purl = format!(
            "pkg:pypi/{}@{}",
            normalize(wheel_name).replace('_', "-"),
            w.version
        );
        let sources: Vec<cant_pack::sbom::SourceRef> = w
            .source
            .iter()
            .map(|f| cant_pack::sbom::SourceRef {
                url: f.url.clone(),
                sha256: f.sha256.clone(),
            })
            .collect();
        // A license `cant` can't read as SPDX: the SBOM names the wheel's own license file,
        // which it also reads for copyleft (pygit2's COPYING is the GPL).
        let license_file = if w.license.is_none() {
            wheel_license_file(&e.path()).map(|f| format!("{app_in_can}/{site_rel}/{dir}/{f}"))
        } else {
            None
        };
        let record = std::fs::read_to_string(e.path().join("RECORD")).unwrap_or_default();
        for line in record.lines() {
            let path = line.split(',').next().unwrap_or("");
            if path.is_empty() || path.starts_with("..") || path.starts_with('/') {
                continue;
            }
            out.push(cant_pack::sbom::SourcePackage {
                purl: purl.clone(),
                name: wheel_name.clone(),
                version: w.version.clone(),
                license: w.license.clone(),
                license_file: license_file.clone(),
                embedded: Vec::new(),
                sources: sources.clone(),
                source_package: None,
                prefix: format!("{app_in_can}/{site_rel}/{path}"),
            });
        }
        // The bytecode compiled from its files: __pycache__ next to each.
        out.push(cant_pack::sbom::SourcePackage {
            purl: purl.clone(),
            name: wheel_name.clone(),
            version: w.version.clone(),
            license: w.license.clone(),
            license_file,
            embedded: Vec::new(),
            sources,
            source_package: None,
            prefix: format!("{app_in_can}/{site_rel}/{dir}"),
        });
    }
    out
}

#[cfg(test)]
mod tests {

    #[test]
    fn excluded_elf_files_need_no_libraries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let python = dir.path();
        // A 64-bit little-endian ELF header, enough for elf_header.
        let elf = [b"\x7fELF\x02\x01".as_slice(), &[0u8; 14]].concat();
        let site = python.join("lib/python3.13/site-packages");
        for f in [
            "bin/python3.13",
            "speech_recognition/flac-linux-x86_64",
            "x/_x.so",
        ] {
            let at = if f.starts_with("bin/") {
                python.join(f)
            } else {
                site.join(f)
            };
            std::fs::create_dir_all(at.parent().expect("parent")).expect("mkdir");
            std::fs::write(&at, &elf).expect("write");
        }
        std::fs::write(site.join("x/__init__.py"), "").expect("write");
        let in_can = "/opt/can/x/python/";
        let names = |exclude: &[&str]| {
            let exclude: Vec<String> = exclude.iter().map(|p| p.to_string()).collect();
            let mut got: Vec<String> = super::elfs_under(python, in_can, &exclude)
                .expect("walk")
                .iter()
                .map(|p| {
                    p.strip_prefix(python)
                        .expect("inside")
                        .display()
                        .to_string()
                })
                .collect();
            got.sort();
            got
        };
        let all = names(&[]);
        assert_eq!(all.len(), 3, "{all:?}");
        // A pattern anywhere in the can, and one anchored at the can's own path.
        for pattern in [
            "**/speech_recognition/flac-*",
            "opt/can/x/python/lib/python3.13/site-packages/speech_recognition/**",
        ] {
            assert_eq!(
                names(&[pattern]),
                ["bin/python3.13", "lib/python3.13/site-packages/x/_x.so"],
                "{pattern}"
            );
        }
        // A pattern for another can's path drops nothing.
        assert_eq!(names(&["opt/can/y/**"]), all);
    }

    #[test]
    fn what_pip_records_about_this_machine_is_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let site = dir.path();
        let info = site.join("httpx-0.29.0.dist-info");
        std::fs::create_dir_all(&info).expect("mkdir");
        std::fs::write(
            info.join("direct_url.json"),
            "{\"url\": \"file:///tmp/x.whl\"}",
        )
        .expect("write");
        std::fs::write(
            info.join("RECORD"),
            "httpx/__init__.py,sha256=a,10\n\
             ../../bin/httpx,sha256=b,200\n\
             bin/httpx2,sha256=c,200\n\
             httpx-0.29.0.dist-info/direct_url.json,sha256=d,30\n\
             httpx-0.29.0.dist-info/RECORD,,\n",
        )
        .expect("write");
        // A dist-info without either, and something else entirely.
        std::fs::create_dir_all(site.join("idna-3.22.dist-info")).expect("mkdir");
        std::fs::create_dir_all(site.join("httpx")).expect("mkdir");
        forget_this_machine(site).expect("forgotten");
        assert!(!info.join("direct_url.json").exists());
        assert_eq!(
            std::fs::read_to_string(info.join("RECORD")).expect("read"),
            "httpx/__init__.py,sha256=a,10\nhttpx-0.29.0.dist-info/RECORD,,\n"
        );
        assert!(forget_this_machine(&site.join("missing")).is_err());
    }

    use super::*;

    #[test]
    fn bundled_sources_are_the_linked_libraries_that_downloads_json_names() {
        let downloads = serde_json::json!({
            "cpython-3.12": {"version": "3.12.16", "url": "https://python.org/P.tar.xz", "sha256": "aa", "licenses": ["Python-2.0", "CNRI-Python"]},
            "bdb": {"version": "6.0.19", "url": "https://mirror/db.tar.gz", "sha256": "bb", "library_names": ["db"], "licenses": ["Sleepycat"]},
            "openssl-3.5": {"version": "3.5.4", "url": "https://openssl/o.tar.gz", "sha256": "cc", "library_names": ["crypto", "ssl"], "licenses": ["Apache-2.0"]},
            "zlib": {"version": "1.3.1", "url": "https://zlib/z.tar.gz", "sha256": "dd", "library_names": ["z"]},
            "readline": {"version": "8.2", "url": "https://gnu/r.tar.gz", "sha256": "ee", "library_names": ["readline"], "licenses": ["GPL-3.0-only"]},
            "binutils": {"version": "2.44", "url": "https://gnu/b.tar.xz", "sha256": "ff"}
        });
        let info = serde_json::json!({"build_info": {
            "core": {"links": [{"name": "dl", "system": true}, {"name": "z", "path_static": "z.a"}]},
            "extensions": {
                "_dbm": [{"variant": "default", "links": [{"name": "db", "path_static": "db.a"}]}],
                "_ssl": [{"variant": "openssl-3.5", "links": [{"name": "ssl"}]}],
                "readline": [
                    {"variant": "libedit", "links": [{"name": "edit"}]},
                    {"variant": "default", "links": [{"name": "edit"}]}
                ],
                "_math": [{"variant": "default"}]
            }
        }});
        let b = bundled(&info, &downloads, "3.12.16").expect("bundled");
        assert_eq!(
            b.keys().map(String::as_str).collect::<Vec<_>>(),
            ["bdb", "cpython", "openssl-3.5", "zlib"]
        );
        assert_eq!(
            b["cpython"].license.as_deref(),
            Some("Python-2.0 AND CNRI-Python")
        );
        assert_eq!(b["bdb"].license.as_deref(), Some("Sleepycat"));
        assert_eq!(b["bdb"].url, "https://mirror/db.tar.gz");
        assert_eq!(b["zlib"].license, None);
        // GNU readline isn't linked (libedit is), so it isn't a source of this build.
        assert!(!b.contains_key("readline"));
        // An entry without a version, url or sha256 is an error, not a gap.
        let broken = serde_json::json!({"cpython-3.12": {"version": "3.12.16"}});
        assert!(bundled(&info, &broken, "3.12.16").is_err());
    }

    #[test]
    fn urls_and_platforms() {
        assert_eq!(
            tarball_url("3.12.16", "20261124", "arm64").expect("arm64"),
            "https://github.com/astral-sh/python-build-standalone/releases/download/20261124/\
             cpython-3.12.16+20261124-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz"
        );
        assert!(tarball_url("3.12.16", "20261124", "riscv64").is_err());
        let darwin = super::super::canfile::DARWIN;
        assert!(
            tarball_url("3.12.16", "20261124", darwin)
                .expect("darwin")
                .ends_with(
                    "cpython-3.12.16+20261124-aarch64-apple-darwin-install_only_stripped.tar.gz"
                )
        );
        let args = platform_args(darwin, "3.12.16").expect("darwin").join(" ");
        for want in [
            "--platform macosx_11_0_arm64",
            "--platform macosx_14_0_universal2",
            "--python-version 3.12",
            "--abi cp312",
        ] {
            assert!(args.contains(want), "{want}: {args}");
        }
        assert!(
            !args.contains("manylinux") && !args.contains("macosx_15"),
            "{args}"
        );
        let args = platform_args("amd64", "3.12.16").expect("amd64").join(" ");
        for want in [
            "--platform manylinux2014_x86_64",
            "--platform manylinux_2_17_x86_64",
            "--platform manylinux_2_41_x86_64",
            "--python-version 3.12",
            "--abi cp312",
            "--abi abi3",
            "--only-binary=:all:",
        ] {
            assert!(args.contains(want), "{want}: {args}");
        }
        assert!(
            !args.contains("manylinux_2_42"),
            "newer than the base's glibc"
        );
    }

    #[test]
    fn the_runtime_keeps_the_interpreter_and_the_standard_library() {
        for (path, kept) in [
            ("bin/python3.12", true),
            ("bin/pip3", false),
            ("bin/python3", false),
            ("lib/python3.12/json/__init__.py", true),
            (
                "lib/python3.12/lib-dynload/_ssl.cpython-312-aarch64-linux-gnu.so",
                true,
            ),
            (
                "lib/python3.12/lib-dynload/_tkinter.cpython-312-aarch64-linux-gnu.so",
                false,
            ),
            ("lib/python3.12/test/test_os.py", false),
            ("lib/python3.12/site-packages/pip/__init__.py", false),
            ("lib/python3.12/site-packages/README.txt", true),
            (
                "lib/python3.12/config-3.12-aarch64-linux-gnu/Makefile",
                false,
            ),
            ("lib/libpython3.12.so.1.0", false),
            ("lib/libtcl9.0.so", false),
            ("include/python3.12/Python.h", false),
            ("share/man/man1/python3.1", false),
        ] {
            assert_eq!(runtime_wanted(path, "3.12"), kept, "{path}");
        }
    }

    #[test]
    fn wheels_come_from_pips_report() {
        let report: Value = serde_json::from_str(
            r#"{"install": [
                {"metadata": {"name": "mcp-server-fetch", "version": "2026.11.27", "license_expression": "MIT"},
                 "download_info": {"url": "https://files.pythonhosted.org/x/mcp_server_fetch-2026.11.27-py3-none-any.whl",
                                   "archive_info": {"hashes": {"sha256": "AB12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"}}}},
                {"metadata": {"name": "markdownify", "version": "1.2.4", "license": "MIT License"},
                 "download_info": {"url": "https://files.pythonhosted.org/y/markdownify-1.2.4-py3-none-any.whl",
                                   "archive_info": {"hashes": {"sha256": "cd12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"}}}}
            ]}"#,
        )
        .expect("json");
        let w = wheels(&report).expect("wheels");
        assert_eq!(w["mcp-server-fetch"].license.as_deref(), Some("MIT"));
        assert_eq!(w["markdownify"].license, None, "not an SPDX identifier");
        assert!(
            w["mcp-server-fetch"].sha256.starts_with("ab12"),
            "lowercased"
        );

        let bad = |url: &str, sha: &str| {
            let r: Value = serde_json::json!({"install": [{"metadata": {"name": "x", "version": "1"},
                "download_info": {"url": url, "archive_info": {"hashes": {"sha256": sha}}}}]});
            wheels(&r).expect_err(url)
        };
        let sha = "a".repeat(64);
        assert!(bad("http://x/x-1-py3-none-any.whl", &sha).contains("https"));
        assert!(bad("https://x/x-1.tar.gz", &sha).contains("source distribution"));
        assert!(bad("https://x/x-1-py3-none-any.whl", "md5").contains("SHA-256"));
        assert!(wheels(&serde_json::json!({})).is_err());
        for (item, want) in [
            (serde_json::json!({"metadata": {}}), "without a name"),
            (
                serde_json::json!({"metadata": {"name": "x"}}),
                "x has no version",
            ),
            (
                serde_json::json!({"metadata": {"name": "x", "version": "1"}}),
                "x has no URL",
            ),
        ] {
            let e = wheels(&serde_json::json!({"install": [item]})).expect_err(want);
            assert!(e.contains(want), "{e}");
        }
        assert!(platform_args("riscv64", "3.12.16").is_err());
        assert_eq!(
            license(&serde_json::json!({"license": "Apache-2.0"})).as_deref(),
            Some("Apache-2.0")
        );
    }

    #[test]
    fn a_single_unambiguous_license_classifier_names_the_license() {
        let c = |cls: &[&str], lic: &str| {
            license(&serde_json::json!({"license": lic, "classifier": cls}))
        };
        // onnxruntime: `License: MIT License` (a phrase, not an id) and one MIT classifier.
        let mit = [
            "License :: OSI Approved :: MIT License",
            "Programming Language :: Python",
        ];
        assert_eq!(c(&mit, "MIT License").as_deref(), Some("MIT"));
        assert_eq!(
            c(&["License :: OSI Approved :: ISC License (ISCL)"], "").as_deref(),
            Some("ISC")
        );
        // An SPDX-like License field still wins over the classifier.
        assert_eq!(c(&mit, "Apache-2.0").as_deref(), Some("Apache-2.0"));
        // Ambiguous ones stay unknown: no version or clause count, or two licenses.
        for cls in [
            &["License :: OSI Approved :: BSD License"][..],
            &["License :: OSI Approved :: Apache Software License"],
            &["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"],
            &[
                "License :: OSI Approved :: MIT License",
                "License :: OSI Approved :: ISC License (ISCL)",
            ],
            &["License :: Public Domain"],
            &[],
        ] {
            assert_eq!(c(cls, ""), None, "{cls:?}");
        }
        assert_eq!(license(&serde_json::json!({"classifier": "MIT"})), None);
    }

    /// A fake download: the files under `dir`, by URL, with their SHA-256; counts requests.
    struct Fake {
        dir: tempfile::TempDir,
        files: std::cell::RefCell<BTreeMap<String, PathBuf>>,
        asked: std::cell::RefCell<Vec<String>>,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                dir: tempfile::tempdir().expect("tempdir"),
                files: Default::default(),
                asked: Default::default(),
            }
        }
        fn serve(&self, url: &str, body: &[u8]) -> String {
            let n = self.files.borrow().len();
            let path = self.dir.path().join(n.to_string());
            std::fs::write(&path, body).expect("write");
            self.files.borrow_mut().insert(url.into(), path);
            cant_store::Digest::of_bytes(body).hex()
        }
        fn fetch(&self, url: &str) -> Result<(PathBuf, String), String> {
            self.asked.borrow_mut().push(url.into());
            let path = self
                .files
                .borrow()
                .get(url)
                .cloned()
                .ok_or_else(|| format!("{url}: HTTP 404"))?;
            let body = std::fs::read(&path).expect("read");
            Ok((path, cant_store::Digest::of_bytes(&body).hex()))
        }
    }

    fn wheel(url: &str, license: &str) -> Wheel {
        Wheel {
            version: "1.0".into(),
            url: url.into(),
            sha256: "e".repeat(64),
            license: Some(license.into()),
            source: None,
        }
    }

    #[test]
    fn copyleft_wheels_point_to_their_source_distribution() {
        let fake = Fake::new();
        let sdist = "https://files.pythonhosted.org/s/certifi-1.0.tar.gz";
        let sha = fake.serve(sdist, b"the source");
        let release = serde_json::json!({"urls": [
            {"packagetype": "bdist_wheel", "url": "https://w", "digests": {"sha256": "1".repeat(64)}},
            {"packagetype": "sdist", "url": sdist, "digests": {"sha256": sha.to_uppercase()}},
        ]});
        fake.serve(
            "https://pypi.test/pypi/certifi/1.0/json",
            release.to_string().as_bytes(),
        );
        let arch = |w: Vec<(&str, Wheel)>| {
            w.into_iter()
                .map(|(n, w)| (n.to_string(), w))
                .collect::<BTreeMap<_, _>>()
        };
        let mut pypi: BTreeMap<String, BTreeMap<String, Wheel>> = BTreeMap::new();
        for a in ["amd64", "arm64"] {
            pypi.insert(
                a.into(),
                arch(vec![
                    (
                        "certifi",
                        wheel("https://w/certifi-1.0-py3-none-any.whl", "MPL-2.0"),
                    ),
                    (
                        "idna",
                        wheel("https://w/idna-1.0-py3-none-any.whl", "BSD-3-Clause"),
                    ),
                ]),
            );
        }
        wheel_sources(
            &|u| fake.fetch(u),
            "https://pypi.test",
            false,
            &BTreeMap::new(),
            &mut pypi,
        )
        .expect("sources");
        for a in ["amd64", "arm64"] {
            let s = pypi[a]["certifi"].source.as_ref().expect("source");
            assert_eq!((s.url.as_str(), s.sha256.as_str()), (sdist, sha.as_str()));
            assert_eq!(pypi[a]["idna"].source, None, "permissive: no source pinned");
        }
        // Each release once, for both architectures; nothing for the permissive one.
        assert_eq!(
            *fake.asked.borrow(),
            ["https://pypi.test/pypi/certifi/1.0/json", sdist]
        );
    }

    /// A Canfile without [build.darwin] locked on a Mac: the Mac's CPython isn't in the lock,
    /// so it is fetched and checked against the build's SHA256SUMS (and a wrong build fails).
    #[test]
    #[ignore = "needs the network"]
    fn own_cpython_is_fetched_when_the_lock_has_none() {
        let home = tempfile::tempdir().expect("home");
        let env = Env::new(home.path(), &super::super::make::tests::test_context());
        let mine = Pinned {
            url: "https://example.invalid/x.tar.gz".into(),
            sha256: "a".repeat(64),
        };
        let runtime = BTreeMap::from([("arm64".to_string(), mine.clone())]);
        // In the lock: taken from it, nothing fetched.
        assert_eq!(
            own_cpython("3.13.18", "20261124", &runtime, "arm64", &env).expect("lock's"),
            mine
        );
        let p =
            own_cpython("3.13.18", "20261124", &runtime, "darwin/arm64", &env).expect("fetched");
        assert!(
            p.url.ends_with(
                "cpython-3.13.18+20261124-aarch64-apple-darwin-install_only_stripped.tar.gz"
            ),
            "{}",
            p.url
        );
        assert_eq!(p.sha256.len(), 64);
        let e = own_cpython("3.13.18", "19000101", &runtime, "darwin/arm64", &env)
            .expect_err("no such build");
        assert!(e.contains("19000101"), "{e}");
    }

    #[test]
    fn build_sources_name_another_projects_source_distribution() {
        let fake = Fake::new();
        // psycopg-binary has no source distribution; psycopg-c's, at the same version, is its
        // source.
        let sdist = "https://files.pythonhosted.org/s/psycopg_c-3.3.11.tar.gz";
        let sha = fake.serve(sdist, b"psycopg-c's source");
        fake.serve(
            "https://pypi.test/pypi/psycopg-c/3.3.11/json",
            serde_json::json!({"urls": [{"packagetype": "sdist", "url": sdist,
                "digests": {"sha256": sha}}]})
            .to_string()
            .as_bytes(),
        );
        fake.serve(
            "https://pypi.test/pypi/no-sdist/3.3.11/json",
            br#"{"urls": []}"#,
        );
        fake.serve(
            "https://pypi.test/pypi/psycopg-binary/3.3.11/json",
            br#"{"urls": []}"#,
        );
        let binary = || {
            let mut w = wheel(
                "https://w/psycopg_binary-3.3.11-cp313-cp313-manylinux_2_17_x86_64.whl",
                "LGPL-3.0-only",
            );
            w.version = "3.3.11".into();
            w
        };
        let run = |sources: &[(&str, &str)], wheels: Vec<(&str, Wheel)>| {
            let sources: BTreeMap<String, String> = sources
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let mut pypi = BTreeMap::from([(
                "amd64".to_string(),
                wheels
                    .into_iter()
                    .map(|(n, w)| (n.to_string(), w))
                    .collect::<BTreeMap<_, _>>(),
            )]);
            wheel_sources(
                &|u| fake.fetch(u),
                "https://pypi.test",
                false,
                &sources,
                &mut pypi,
            )
            .map(|()| pypi)
        };
        // Named in any PEP 503 spelling: the other project's source distribution, checked.
        let pypi = run(
            &[("Psycopg_Binary", "psycopg-c")],
            vec![("psycopg-binary", binary())],
        )
        .expect("sources");
        let s = pypi["amd64"]["psycopg-binary"]
            .source
            .as_ref()
            .expect("source");
        assert_eq!((s.url.as_str(), s.sha256.as_str()), (sdist, sha.as_str()));
        // The named project has no source distribution either: refused, never the wheel.
        let err = run(
            &[("psycopg-binary", "no-sdist")],
            vec![("psycopg-binary", binary())],
        )
        .expect_err("no sdist");
        assert!(
            err.contains("psycopg-binary's source is no-sdist's, but PyPI has no source"),
            "{err}"
        );
        // An entry for no package whose source is needed is stale: a permissive package, or
        // one not in the lock.
        let err = run(
            &[("idna", "psycopg-c"), ("gone", "psycopg-c")],
            vec![(
                "idna",
                wheel("https://w/idna-1.0-py3-none-any.whl", "BSD-3-Clause"),
            )],
        )
        .expect_err("stale");
        assert!(
            err.contains("build.sources: gone, idna names no package whose source"),
            "{err}"
        );
        // Without an entry, the message says where one would go.
        let err = run(&[], vec![("psycopg-binary", binary())]).expect_err("none");
        assert!(err.contains("name it in [build.sources]"), "{err}");
        assert_eq!(pep503("Psycopg__Binary.x"), "psycopg-binary-x");
    }

    #[test]
    fn a_copyleft_wheel_without_a_source_distribution() {
        let fake = Fake::new();
        fake.serve("https://pypi.test/pypi/pure/1.0/json", br#"{"urls": []}"#);
        fake.serve("https://pypi.test/pypi/native/1.0/json", br#"{"urls": []}"#);
        fake.serve("https://pypi.test/pypi/broken/1.0/json", b"not json");
        let one = |name: &str, w: Wheel| {
            let mut pypi =
                BTreeMap::from([("amd64".to_string(), BTreeMap::from([(name.to_string(), w)]))]);
            wheel_sources(
                &|u| fake.fetch(u),
                "https://pypi.test",
                false,
                &BTreeMap::new(),
                &mut pypi,
            )
            .map(|()| pypi["amd64"][name].source.clone())
        };
        // Pure Python: the wheel's files are the source.
        let pure = "https://w/pure-1.0-py3-none-any.whl";
        let s = one("pure", wheel(pure, "LGPL-3.0-or-later"))
            .expect("pure")
            .expect("source");
        assert_eq!((s.url.as_str(), s.sha256), (pure, "e".repeat(64)));
        // Compiled: no source to point to.
        let err = one(
            "native",
            wheel(
                "https://w/native-1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
                "GPL-3.0-only",
            ),
        )
        .expect_err("native");
        assert!(err.contains("no source distribution"), "{err}");
        assert!(err.contains("GPL-3.0-only"), "{err}");
        // A license `cant` can't read counts as copyleft: its source is pinned, or the lock
        // fails.
        let unknown = |url: &str| Wheel {
            license: None,
            ..wheel(url, "")
        };
        let s = one("pure", unknown(pure)).expect("pure").expect("source");
        assert_eq!(s.url, pure);
        let err = one(
            "native",
            unknown("https://w/native-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"),
        )
        .expect_err("native");
        assert!(
            err.contains("its license is unknown (its metadata names no SPDX license)"),
            "{err}"
        );
        let err = one("broken", wheel(pure, "MPL-2.0")).expect_err("broken");
        assert!(err.contains("/pypi/broken/1.0/json"), "{err}");
        let err = one("missing", wheel(pure, "MPL-2.0")).expect_err("missing");
        assert!(err.contains("HTTP 404"), "{err}");
    }

    #[test]
    fn a_source_distribution_must_be_on_https_and_match_its_hash() {
        let fake = Fake::new();
        let release = |url: &str, sha: &str| {
            serde_json::json!({"urls": [{"packagetype": "sdist", "url": url, "digests": {"sha256": sha}}]})
                .to_string()
        };
        let good = fake.serve("https://s/a.tar.gz", b"a");
        fake.serve(
            "https://pypi.test/pypi/plain/1.0/json",
            release("http://s/a.tar.gz", &good).as_bytes(),
        );
        fake.serve(
            "https://pypi.test/pypi/swapped/1.0/json",
            release("https://s/a.tar.gz", &"0".repeat(64)).as_bytes(),
        );
        let local = fake.serve("file:///s/b.tar.gz", b"b");
        fake.serve(
            "https://pypi.test/pypi/local/1.0/json",
            release("file:///s/b.tar.gz", &local).as_bytes(),
        );
        let one = |name: &str, allow_file_urls: bool| {
            let mut pypi = BTreeMap::from([(
                "amd64".to_string(),
                BTreeMap::from([(
                    name.to_string(),
                    wheel("https://w/x-1.0-py3-none-any.whl", "MPL-2.0"),
                )]),
            )]);
            wheel_sources(
                &|u| fake.fetch(u),
                "https://pypi.test",
                allow_file_urls,
                &BTreeMap::new(),
                &mut pypi,
            )
            .map(|()| pypi["amd64"][name].source.clone().expect("source").url)
        };
        assert!(
            one("plain", false)
                .expect_err("http")
                .contains("isn't on https")
        );
        assert!(
            one("swapped", false)
                .expect_err("hash")
                .contains("but PyPI lists")
        );
        assert!(
            one("local", false)
                .expect_err("file")
                .contains("isn't on https")
        );
        assert_eq!(one("local", true).expect("allowed"), "file:///s/b.tar.gz");
        assert_eq!(sdist(&serde_json::json!({})), None);
    }

    #[test]
    fn a_wheels_license_file_is_found_in_its_dist_info() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path();
        assert_eq!(wheel_license_file(d), None);
        std::fs::write(d.join("NOTICE"), "").expect("write");
        assert_eq!(wheel_license_file(d).as_deref(), Some("NOTICE"));
        std::fs::write(d.join("LICENSE.txt"), "").expect("write");
        std::fs::write(d.join("METADATA"), "").expect("write");
        std::fs::create_dir(d.join("COPYING.d")).expect("mkdir"); // a directory, not a file
        assert_eq!(wheel_license_file(d).as_deref(), Some("LICENSE.txt"));
        // PEP 639's licenses/ first, however deep.
        std::fs::create_dir_all(d.join("licenses/vendor/libgit2")).expect("mkdir");
        std::fs::write(d.join("licenses/vendor/libgit2/COPYING"), "").expect("write");
        assert_eq!(
            wheel_license_file(d).as_deref(),
            Some("licenses/vendor/libgit2/COPYING")
        );
        std::fs::write(d.join("licenses/AUTHORS.md"), "").expect("write");
        std::fs::write(d.join("licenses/COPYING"), "").expect("write");
        assert_eq!(wheel_license_file(d).as_deref(), Some("licenses/COPYING"));
    }

    #[test]
    fn sbom_packages_point_copyleft_wheels_to_their_sources() {
        let dir = tempfile::tempdir().expect("tempdir");
        let staged = Staged {
            root: dir.path().into(),
            app: dir.path().join("app"),
            notes: Default::default(),
            cant: "/nonexistent/cant".into(),
        };
        let site = staged.app.join("python/lib/python3.12/site-packages");
        for (dist, file) in [
            ("certifi-1.0.dist-info", "certifi/cacert.pem"),
            ("idna-1.0.dist-info", "idna/core.py"),
            ("pygit2-1.0.dist-info", "pygit2/__init__.py"),
        ] {
            std::fs::create_dir_all(site.join(dist)).expect("mkdir");
            std::fs::write(
                site.join(dist).join("RECORD"),
                format!("{file},sha256=x,1\n../../bin/x,,\n"),
            )
            .expect("record");
        }
        std::fs::create_dir_all(site.join("pygit2-1.0.dist-info/licenses")).expect("mkdir");
        std::fs::write(site.join("pygit2-1.0.dist-info/licenses/COPYING"), "GPL").expect("write");
        std::fs::create_dir_all(site.join("not-a-dist")).expect("mkdir");
        let mut certifi = wheel("https://w/certifi-1.0-py3-none-any.whl", "MPL-2.0");
        certifi.source = Some(SourceFile {
            url: "https://s/certifi-1.0.tar.gz".into(),
            sha256: "5".repeat(64),
        });
        let lock = Lock {
            runtime: [(
                "amd64".to_string(),
                Pinned {
                    url: "https://p/cpython.tar.gz".into(),
                    sha256: "0".repeat(64),
                },
            )]
            .into(),
            bundled: [(
                "amd64".to_string(),
                BTreeMap::from([
                    (
                        "cpython".to_string(),
                        Bundled {
                            version: "3.12.9".into(),
                            url: "https://python.org/Python-3.12.9.tar.xz".into(),
                            sha256: "1".repeat(64),
                            license: Some("Python-2.0".into()),
                        },
                    ),
                    (
                        "bdb".to_string(),
                        Bundled {
                            version: "6.2.32".into(),
                            url: "https://x/db-6.2.32.tar.gz".into(),
                            sha256: "2".repeat(64),
                            license: Some("Sleepycat".into()),
                        },
                    ),
                ]),
            )]
            .into(),
            pypi: [(
                "amd64".to_string(),
                BTreeMap::from([
                    ("certifi".to_string(), certifi),
                    (
                        "idna".to_string(),
                        wheel("https://w/idna-1.0-py3-none-any.whl", "BSD-3-Clause"),
                    ),
                    (
                        "pygit2".to_string(),
                        Wheel {
                            license: None,
                            ..wheel("https://w/pygit2-1.0-cp312-cp312-linux.whl", "")
                        },
                    ),
                ]),
            )]
            .into(),
            ..Lock::default()
        };
        let p = sbom_packages(&lock, &staged, "3.12.9", "20261201", "amd64", "opt/can/f");
        assert_eq!(
            p[0].sources[0].url,
            "https://python.org/Python-3.12.9.tar.xz"
        );
        assert_eq!(p[0].embedded[0].name, "bdb");
        let certifi: Vec<_> = p.iter().filter(|x| x.name == "certifi").collect();
        assert_eq!(certifi.len(), 2, "its file and its dist-info");
        assert!(certifi.iter().all(|x| x.sources.len() == 1 && x.sources[0].url == "https://s/certifi-1.0.tar.gz"));
        assert!(
            p.iter()
                .filter(|x| x.name == "idna")
                .all(|x| x.sources.is_empty())
        );
        assert!(p.iter().any(
            |x| x.prefix == "opt/can/f/python/lib/python3.12/site-packages/certifi/cacert.pem"
        ));
        // A license `cant` can't read: its own license file, for every file of the wheel.
        let pygit2: Vec<_> = p.iter().filter(|x| x.name == "pygit2").collect();
        assert_eq!(pygit2.len(), 2);
        assert!(pygit2.iter().all(|x| x.license_file.as_deref()
            == Some("opt/can/f/python/lib/python3.12/site-packages/pygit2-1.0.dist-info/licenses/COPYING")));
        assert!(
            p.iter()
                .filter(|x| x.name == "idna")
                .all(|x| x.license_file.is_none())
        );
        // No packages for an architecture the lock doesn't have.
        assert_eq!(
            sbom_packages(&lock, &staged, "3.12.9", "20261201", "arm64", "opt/can/f").len(),
            1
        );
    }
}
