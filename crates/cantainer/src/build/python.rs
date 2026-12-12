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
use super::canfile::{ARCHITECTURES, Bundled, Lock, Pinned, Recipe, Wheel, python_minor};
use super::make::{Env, Staged, check_listed, run_in_cant};

const RESOLVER: &str =
    r#""/etc/nsswitch.conf", "/etc/hosts", "/etc/resolv.conf", "/etc/host.conf", "/etc/gai.conf""#;

/// python-build-standalone's name for an architecture.
fn triple(arch: &str) -> Result<&'static str, String> {
    match arch {
        "amd64" => Ok("x86_64-unknown-linux-gnu"),
        "arm64" => Ok("aarch64-unknown-linux-gnu"),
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

/// pip's options to pick wheels for `arch` (glibc up to the base's 2.41), CPython `version`.
fn platform_args(arch: &str, version: &str) -> Result<Vec<String>, String> {
    let m = machine(arch)?;
    let mut out = Vec::new();
    for tag in ["manylinux1", "manylinux2010", "manylinux2014"] {
        out.push("--platform".into());
        out.push(format!("{tag}_{m}"));
    }
    for minor in 5..=41 {
        out.push("--platform".into());
        out.push(format!("manylinux_2_{minor}_{m}"));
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
    for a in ARCHITECTURES {
        let url = tarball_url(py, build, a)?;
        let got = env.fetch(&url, &Expect::Anything)?;
        check_listed(&sums, &url, &got.sha256).map_err(|e| format!("{sums_url}: {e}"))?;
        runtime.insert(
            (*a).to_string(),
            Pinned {
                url,
                sha256: got.sha256,
            },
        );
    }
    let bundled = lock_bundled(env, &r.canfile.name, py, build, &sums)?;
    let here = cant_pack::layout::this_platform().architecture;
    let tools = tools(env, py, &runtime[&here])?;
    let staged = Staged::new(env, &r.canfile.name)?;
    let home = staged.root.join("home");
    std::fs::create_dir_all(&home).map_err(|e| format!("{}: {e}", home.display()))?;
    let mut pypi = BTreeMap::new();
    for a in ARCHITECTURES {
        let report = staged.root.join(format!("report-{a}.json"));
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
        pypi.insert((*a).to_string(), wheels(&json)?);
    }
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
    for a in ARCHITECTURES {
        let url = full_url(py, build, a)?;
        let got = env.fetch(&url, &Expect::Anything)?;
        check_listed(sums, &url, &got.sha256).map_err(|e| format!("{url}: {e}"))?;
        let dest = scratch.root.join(format!("full-{a}"));
        archive::unpack(&got.path, Kind::Tar(Compression::Zstd), None, &dest, |p| {
            p == "python/PYTHON.json"
        })?;
        let path = dest.join("python/PYTHON.json");
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{url}: PYTHON.json: {e}"))?;
        let info: Value =
            serde_json::from_str(&text).map_err(|e| format!("{url}: PYTHON.json: {e}"))?;
        out.insert((*a).to_string(), bundled(&info, &downloads, py)?);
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
            },
        );
    }
    Ok(out)
}

/// A package's license as an SPDX expression, if its metadata gives one: `License-Expression`,
/// or a `License` field that is a single SPDX-like identifier (`MIT`, `Apache-2.0`).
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
    }
    m.push_str("]\n");
    m
}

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
    let dir = scratch.join(format!("wheels-{arch}"));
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
    Ok(())
}

/// Every ELF file under `dir`.
fn elfs_under(dir: &Path) -> Result<Vec<PathBuf>, String> {
    Ok(archive::walk(dir)?
        .into_iter()
        .map(|rel| dir.join(rel))
        .filter(|p| super::make::elf_header(p).is_some())
        .collect())
}

/// For `--lock`: the interpreter and every native extension of `arch` (CPython's own and the
/// wheels'), unpacked under `dest`, so their system libraries can be pinned.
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
    let here = cant_pack::layout::this_platform().architecture;
    let tools = tools(env, py, &lock.runtime[&here])?;
    let staged = Staged::new(env, &r.canfile.name)?;
    let site = dest.join("site");
    install_wheels(lock, py, arch, env, &tools, &staged, &site)?;
    let mut out = elfs_under(&python)?;
    out.extend(elfs_under(&site)?);
    Ok(out)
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
    let tools = tools(env, py, pinned)?;
    let site = python.join(format!("lib/python{minor}/site-packages"));
    install_wheels(lock, py, arch, env, &tools, staged, &site)?;

    let module = r.canfile.build.run.replace('.', "/");
    if !site.join(&module).join("__main__.py").is_file()
        && !site.join(format!("{module}.py")).is_file()
    {
        return Err(format!(
            "the package has no module `{}` to run with `python -m` (build.run)",
            r.canfile.build.run
        ));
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
                license_file: None,
                embedded: Vec::new(),
                sources: Vec::new(),
                prefix: format!("{app_in_can}/{site_rel}/{path}"),
            });
        }
        // The bytecode compiled from its files: __pycache__ next to each.
        out.push(cant_pack::sbom::SourcePackage {
            purl: purl.clone(),
            name: wheel_name.clone(),
            version: w.version.clone(),
            license: w.license.clone(),
            license_file: None,
            embedded: Vec::new(),
            sources: Vec::new(),
            prefix: format!("{app_in_can}/{site_rel}/{dir}"),
        });
    }
    out
}

#[cfg(test)]
mod tests {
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
}
