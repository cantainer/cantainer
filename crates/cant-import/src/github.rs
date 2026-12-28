//! The GitHub releases adapter (design/CAN-IMPORT.md §3.4; 15.6): one release of one repository,
//! from its release document (`GET /repos/O/R/releases/tags/TAG`), the repository's and its
//! license's, and one asset per target, to a [`PackageDescriptor`] with the `binary` layout.
//!
//! Assets are chosen by documented patterns (an OS and an architecture in the name, nothing
//! for another platform, an archive or a program, not a package or a signature), or by a
//! reviewed override's `assets`. Each is downloaded, checked against the release's digest and
//! opened with the builder's limits ([`cant_build::archive`]); its program must pass the
//! builder's own check ([`cant_build::check_program`]). Nothing in it runs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cant_build::archive::{self, Kind};
use cant_build::canfile::is_license_name;
use serde_json::Value;

use crate::descriptor::{
    self, Artifact, BinaryLayout, Classification, Diagnostic, Distribution, DocRef, EntryKind,
    EntryPoint, License, OsLayout, PackageDescriptor, RuntimeConstraints, SCHEMA_VERSION, Upstream,
};
use crate::plan::{Code, Override, Overrides};
use crate::reference::{self, PackageRef};
use crate::source::{Document, ImportError, MetaRequest, MetadataSource};

/// GitHub's REST API for repositories.
pub const API: &str = "https://api.github.com/repos";

/// The largest asset read (github-mcp-server's are 10 MB, gh's 15 MB).
pub const MAX_ASSET: u64 = 256 << 20;

/// The targets, in the order the program is looked for (Linux first: a binary can is built for
/// Linux, and darwin's program is the one named like Linux's).
const ORDER: &[&str] = &["linux/amd64", "linux/arm64", "darwin/arm64"];

/// Describes `r` (a `github://` reference) from `source`, downloading one asset per target
/// under `scratch`. Without a tag, the repository's latest release chooses one; only that
/// release's documents are inputs. `overrides` may name the assets and the program, which a
/// release's names can't always say.
pub fn describe(
    r: &PackageRef,
    source: &dyn MetadataSource,
    scratch: &Path,
    overrides: &Overrides,
) -> Result<PackageDescriptor, ImportError> {
    let PackageRef::GithubRelease { owner, repo, tag } = r else {
        return Err(ImportError(format!("{r}: not a github:// reference")));
    };
    let api = format!("{API}/{owner}/{repo}");
    let tag = match tag {
        Some(t) => t.clone(),
        None => latest(&api, source)?,
    };
    let rdoc = source.get(&MetaRequest::document(format!("{api}/releases/tags/{tag}")))?;
    let release = json(&rdoc)?;
    let repo_doc = source.get(&MetaRequest::document(&api))?;
    let repo_json = json(&repo_doc)?;

    let mut diagnostics = Vec::new();
    let mut diag = |code: Code, detail: String| diagnostics.push(Diagnostic { code, detail });
    if text(&release, "tag_name") != Some(tag.as_str()) {
        diag(
            Code::IdentityMismatch,
            format!(
                "the release document is of tag {}",
                text(&release, "tag_name")
                    .unwrap_or("(none)")
                    .escape_debug()
            ),
        );
    }
    let full = format!("{owner}/{repo}");
    if !text(&repo_json, "full_name").is_some_and(|n| n.eq_ignore_ascii_case(&full)) {
        diag(
            Code::IdentityMismatch,
            format!(
                "the repository document is of {} (moved or renamed?)",
                text(&repo_json, "full_name")
                    .unwrap_or("(none)")
                    .escape_debug()
            ),
        );
    }

    let unversioned = r.unversioned().to_string();
    let ov: Option<&Override> = overrides
        .entries
        .iter()
        .find(|o| o.package == unversioned && (o.versions == "*" || o.versions == tag));
    let assets = release_assets(&release, &rdoc.url)?;
    let (version, tag_tpl) = match tag.strip_prefix('v') {
        Some(v) if v.starts_with(|c: char| c.is_ascii_digit()) => (v.to_string(), "v{version}"),
        _ => (tag.clone(), "{version}"),
    };

    // One asset per target, by the override's names or the patterns.
    let mut chosen: BTreeMap<&str, &Asset> = BTreeMap::new();
    for t in ORDER {
        let named = ov.and_then(|o| o.assets.get(*t));
        match pick(&assets, t, named) {
            Ok(Some(a)) => {
                chosen.insert(t, a);
            }
            Ok(None) => {}
            Err(why) => diag(Code::AssetAmbiguous, format!("{t}: {why}")),
        }
    }

    // Download and open each; the program is found in the first, and must be in the rest.
    // In target order: the program is found in the first, Linux when there is one.
    let mut opened: Vec<(&str, Opened, Document)> = Vec::new();
    for t in ORDER {
        let Some(a) = chosen.get(t) else { continue };
        let doc = source.get(&MetaRequest {
            url: a.url.clone(),
            max_bytes: MAX_ASSET,
        })?;
        if let Some(want) = &a.sha256
            && &doc.sha256 != want
        {
            return Err(ImportError(format!(
                "{}: the asset's SHA-256 is {}, not the release's {want}",
                a.url, doc.sha256
            )));
        }
        let dir = scratch.join(t.replace('/', "-"));
        let o = open(&doc, &dir, lock_key(t), repo)?;
        opened.push((t, o, doc));
    }
    let at = |t: &str| {
        opened
            .iter()
            .find(|(x, _, _)| *x == t)
            .map(|(_, o, d)| (o, d))
            .expect("opened")
    };
    let program = ov.and_then(|o| o.program.clone());
    let mut runs: BTreeMap<&str, String> = BTreeMap::new();
    let mut entry_points = Vec::new();
    if let Some((first, o, _)) = opened.first() {
        let found = choose(o, repo, program.as_deref());
        match found {
            Choice::One(run) => {
                runs.insert(first, run);
            }
            Choice::Several(all) => {
                // The planner says it's ambiguous; every candidate is an entry point.
                for run in all {
                    entry_points.push(EntryPoint {
                        name: base_name(&run).to_string(),
                        target: run,
                        kind: EntryKind::Executable,
                    });
                }
            }
            Choice::Missing(why) => diag(Code::EntrypointMissing, format!("{first}: {why}")),
        }
    }
    let main_run = runs.values().next().cloned();
    if let Some(main) = &main_run {
        let name = base_name(main).to_string();
        for (t, o, _) in opened.iter().skip(1) {
            // The same path on Linux; on macOS the program of the same name, wherever it is.
            let same = if t.starts_with("linux/") {
                o.programs.iter().find(|p| *p == main)
            } else {
                o.programs
                    .iter()
                    .find(|p| *p == main)
                    .or_else(|| o.programs.iter().find(|p| base_name(p) == name))
            };
            match same {
                Some(run) => {
                    runs.insert(t, run.clone());
                }
                None => diag(
                    Code::AssetAmbiguous,
                    format!(
                        "{t}: {} has no program `{main}` for this platform",
                        chosen[t].name
                    ),
                ),
            }
        }
        entry_points.push(EntryPoint {
            name,
            target: main.clone(),
            kind: EntryKind::Executable,
        });
    }

    // One URL pattern per OS, checked against every asset it stands for.
    let checksums = match checksums_file(&assets, &version, owner, repo, tag_tpl) {
        Some((tpl, url)) => Some((tpl, source.get(&MetaRequest::document(&url))?)),
        None => None,
    };
    let mut layouts: BTreeMap<&str, OsLayout> = BTreeMap::new();
    let mut covered: Vec<&str> = Vec::new();
    for os in ["linux", "darwin"] {
        let targets: Vec<&str> = ORDER
            .iter()
            .copied()
            .filter(|t| t.starts_with(os) && runs.contains_key(t))
            .collect();
        let Some(&first) = targets.first() else {
            continue;
        };
        let mut arch = BTreeMap::new();
        let mut template: Option<String> = None;
        for t in &targets {
            let a = chosen[t];
            match pattern(&a.name, &version, t) {
                Some((tpl, spelling))
                    if template.as_ref().is_none_or(|x| *x == tpl)
                        && a.url
                            == release_url(owner, repo, tag_tpl, &tpl, &version, &spelling) =>
                {
                    template = Some(tpl);
                    arch.insert(arch_key(t).to_string(), spelling);
                    covered.push(t);
                }
                _ => diag(
                    Code::AssetAmbiguous,
                    format!(
                        "{t}: no one URL pattern fits {} and the other {os} assets",
                        a.name
                    ),
                ),
            }
        }
        let Some(template) = template else { continue };
        let (o, _) = at(first);
        let sums = checksums.as_ref().and_then(|(tpl, doc)| {
            let listed = targets
                .iter()
                .filter(|t| covered.contains(t))
                .all(|t| listed_in(doc, &chosen[t].name, &at(t).1.sha256));
            if !listed {
                diag(
                    Code::AssetAmbiguous,
                    format!("{os}: the checksums file doesn't list every chosen asset"),
                );
            }
            listed.then(|| tpl.clone())
        });
        layouts.insert(
            os,
            OsLayout {
                url: format!(
                    "https://github.com/{owner}/{repo}/releases/download/{tag_tpl}/{template}"
                ),
                arch,
                checksums: sums,
                run: runs[first].clone(),
                strip_top_dir: o.top_dir,
            },
        );
    }

    // The license: the repository's, at the tag; its text only when an archive has none.
    let mut documents = vec![doc_ref(&rdoc), doc_ref(&repo_doc)];
    let (license, license_text) = if repo_json["license"].is_object() {
        let ldoc = source.get(&MetaRequest::document(format!("{api}/license?ref={tag}")))?;
        let l = json(&ldoc)?;
        documents.push(doc_ref(&ldoc));
        let spdx = text(&l["license"], "spdx_id").filter(|s| *s != "NOASSERTION");
        let license = match spdx {
            Some(s) if cant_build::canfile::is_spdx_expression(s) => License {
                spdx: Some(s.into()),
                declared: None,
            },
            _ => License {
                spdx: None,
                declared: text(&l["license"], "name")
                    .filter(|n| descriptor::one_line(n, 256))
                    .map(str::to_string),
            },
        };
        let url = text(&l, "download_url")
            .filter(|u| descriptor::https(u))
            .map(str::to_string);
        (license, url)
    } else {
        (License::default(), None)
    };
    let shipped = covered.iter().all(|t| at(t).0.licensed(&runs[t]));
    if let Some((_, sums)) = &checksums {
        documents.push(doc_ref(sums));
    }

    let artifacts: Vec<Artifact> = covered
        .iter()
        .map(|t| Artifact {
            url: chosen[t].url.clone(),
            sha256: at(t).1.sha256.clone(),
            platform: (*t).to_string(),
        })
        .collect();
    let binary = (!layouts.is_empty()).then(|| BinaryLayout {
        version: version.clone(),
        source_url: Some(format!(
            "https://github.com/{owner}/{repo}/archive/refs/tags/{tag_tpl}.tar.gz"
        )),
        license_url: (!shipped).then_some(license_text).flatten(),
        linux: layouts.remove("linux"),
        darwin: layouts.remove("darwin"),
    });
    // The asset the program was found in is a document of the descriptor, as npm's tarball is.
    let entry_doc = match opened.first() {
        Some((_, _, d)) => {
            documents.push(doc_ref(d));
            d.sha256.clone()
        }
        None => rdoc.sha256.clone(),
    };
    documents.sort();
    documents.dedup();
    let license_doc = documents
        .iter()
        .find(|d| d.url == format!("{api}/license?ref={tag}"))
        .map_or(repo_doc.sha256.clone(), |d| d.sha256.clone());
    let provenance: BTreeMap<String, String> = [
        ("identity", rdoc.sha256.clone()),
        ("version", rdoc.sha256.clone()),
        ("artifacts", rdoc.sha256.clone()),
        ("entry_points", entry_doc),
        ("license", license_doc),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();

    let d = PackageDescriptor {
        schema_version: SCHEMA_VERSION,
        package: unversioned,
        requested_version: r.version().map(str::to_string),
        resolved_version: tag.clone(),
        distribution: Distribution::NativeBinary,
        artifacts,
        description: text(&repo_json, "description")
            .filter(|s| descriptor::one_line(s, descriptor::MAX_DESCRIPTION))
            .map(str::to_string),
        upstream: Upstream {
            repository: Some(format!("https://github.com/{owner}/{repo}")),
            homepage: text(&repo_json, "homepage")
                .filter(|h| descriptor::https(h))
                .map(str::to_string),
        },
        runtime: RuntimeConstraints::default(),
        entry_points,
        env: Vec::new(),
        license,
        install_scripts: false,
        yanked: false,
        deprecated: false,
        mutable: release["immutable"].as_bool() != Some(true),
        prerelease: release["prerelease"].as_bool() == Some(true),
        binary,
        classification: Classification::Cli,
        classification_evidence: Some(
            "a release doesn't say; a reviewed override can (mcp = true)".into(),
        ),
        diagnostics,
        documents,
        provenance,
    };
    d.check()
        .map_err(|e| ImportError(format!("{r}: {}", e.join("; "))))?;
    Ok(d)
}

/// The tag of the repository's latest release (prereleases and drafts are never latest).
fn latest(api: &str, source: &dyn MetadataSource) -> Result<String, ImportError> {
    let url = format!("{api}/releases/latest");
    let v = json(&source.get(&MetaRequest::document(&url))?)?;
    let tag = text(&v, "tag_name").ok_or_else(|| ImportError(format!("{url}: no tag_name")))?;
    reference::git_tag(tag).map_err(|e| ImportError(format!("{url}: {e}")))?;
    Ok(tag.to_string())
}

fn json(d: &Document) -> Result<Value, ImportError> {
    serde_json::from_slice(&d.bytes).map_err(|e| ImportError(format!("{}: {e}", d.url)))
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str().filter(|s| !s.is_empty())
}

fn doc_ref(d: &Document) -> DocRef {
    DocRef {
        url: d.url.clone(),
        sha256: d.sha256.clone(),
    }
}

/// A plan target's lock key (`linux/amd64` is `amd64`).
fn lock_key(t: &str) -> &str {
    t.strip_prefix("linux/").unwrap_or(t)
}

/// The architecture in a target (`darwin/arm64` is `arm64`).
fn arch_key(t: &str) -> &str {
    t.rsplit('/').next().unwrap_or(t)
}

fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// One asset of the release.
struct Asset {
    name: String,
    url: String,
    /// From the release's `digest` (`sha256:...`); none on releases made before GitHub kept them.
    sha256: Option<String>,
}

fn release_assets(release: &Value, url: &str) -> Result<Vec<Asset>, ImportError> {
    let bad = |what: &str| ImportError(format!("{url}: {what}"));
    let mut out = Vec::new();
    for a in release["assets"]
        .as_array()
        .ok_or_else(|| bad("no assets"))?
    {
        let name = text(a, "name").ok_or_else(|| bad("an asset without a name"))?;
        let download = text(a, "browser_download_url")
            .filter(|u| descriptor::https(u))
            .ok_or_else(|| bad(&format!("{name}: no https:// browser_download_url")))?;
        let sha256 = match text(a, "digest") {
            None => None,
            Some(d) => Some(
                d.strip_prefix("sha256:")
                    .map(str::to_ascii_lowercase)
                    .filter(|h| descriptor::sha256(h))
                    .ok_or_else(|| bad(&format!("{name}: digest `{d}` isn't a sha256")))?,
            ),
        };
        out.push(Asset {
            name: name.to_string(),
            url: download.to_string(),
            sha256,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Endings of files that are never a program to run: packages, installers, signatures,
/// checksums, SBOMs, provenance.
const NOT_PROGRAMS: &[&str] = &[
    ".deb",
    ".rpm",
    ".apk",
    ".msi",
    ".pkg",
    ".exe",
    ".dmg",
    ".appimage",
    ".snap",
    ".sig",
    ".asc",
    ".pem",
    ".crt",
    ".cert",
    ".sbom",
    ".spdx",
    ".json",
    ".txt",
    ".md",
    ".sha256",
    ".sha512",
    ".sha256sum",
    ".md5",
    ".jsonl",
    ".bundle",
    ".pub",
    ".yaml",
    ".yml",
];

/// Tokens of a platform no can is built for.
const OTHER_PLATFORMS: &[&str] = &[
    "windows",
    "win",
    "win32",
    "win64",
    "freebsd",
    "netbsd",
    "openbsd",
    "dragonfly",
    "illumos",
    "solaris",
    "android",
    "ios",
    "i386",
    "386",
    "i686",
    "x86",
    "armv5",
    "armv6",
    "armv7",
    "armhf",
    "armel",
    "arm",
    "s390x",
    "ppc64",
    "ppc64le",
    "riscv64",
    "mips",
    "mipsle",
    "mips64",
    "mips64le",
    "loong64",
    "wasm",
    "js",
];

/// A name's platform words: lowercase, `x86_64`/`x86-64` as `amd64`, `aarch64` as `arm64`,
/// `macos`/`osx`/`apple-darwin` as `darwin`, split on anything but letters and digits.
fn words(name: &str) -> BTreeSet<String> {
    let mut n = name.to_ascii_lowercase();
    for (from, to) in [
        ("x86_64", "amd64"),
        ("x86-64", "amd64"),
        ("aarch64", "arm64"),
        ("apple-darwin", "darwin"),
        ("macos", "darwin"),
        ("osx", "darwin"),
    ] {
        n = n.replace(from, to);
    }
    n.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether an asset is an archive or a program (not a package, signature or text), for
/// target `t` by its name.
fn fits(name: &str, t: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if NOT_PROGRAMS.iter().any(|e| lower.ends_with(e))
        || lower.contains("checksum")
        || lower.contains("sha256sum")
    {
        return false;
    }
    // A plain file: no ending made of letters only (`tool_1.2.3_linux_amd64` is one).
    if archive::kind(name) == Kind::Plain
        && lower
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.chars().all(|c| c.is_ascii_alphabetic()))
    {
        return false;
    }
    let w = words(name);
    let (os, arch) = t.split_once('/').unwrap_or((t, ""));
    let other_arch = if arch == "amd64" { "arm64" } else { "amd64" };
    let arch_ok = w.contains(arch) || (arch == "amd64" && w.contains("x64"));
    w.contains(os)
        && arch_ok
        && !w.contains(other_arch)
        && !OTHER_PLATFORMS.iter().any(|p| w.contains(*p))
}

/// Target `t`'s asset: the override's (by name), else the one asset the patterns fit (a
/// macOS `universal` one when there is no arm64 one). None when no asset fits; an error when
/// several do, or the override names none.
fn pick<'a>(
    assets: &'a [Asset],
    t: &str,
    named: Option<&String>,
) -> Result<Option<&'a Asset>, String> {
    if let Some(name) = named {
        return assets
            .iter()
            .find(|a| &a.name == name)
            .map(Some)
            .ok_or_else(|| format!("the override names `{name}`, which the release hasn't"));
    }
    let mut found: Vec<&Asset> = assets.iter().filter(|a| fits(&a.name, t)).collect();
    if found.is_empty() && t == "darwin/arm64" {
        // A universal macOS build runs on Apple silicon too.
        found = assets
            .iter()
            .filter(|a| {
                let w = words(&a.name);
                (w.contains("universal") || w.contains("all"))
                    && fits(&format!("{}-arm64", a.name), t)
            })
            .collect();
    }
    match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => Err(format!(
            "{} assets fit ({}); an override's assets names one",
            many.len(),
            many.iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// An asset's name as a pattern: the version as `{version}`, then target `t`'s architecture as
/// `{arch}`, with how upstream spells it.
fn pattern(name: &str, version: &str, t: &str) -> Option<(String, String)> {
    let spellings: &[&str] = match arch_key(t) {
        "amd64" => &["x86_64", "x86-64", "amd64", "x64"],
        _ => &["aarch64", "arm64", "universal", "all"],
    };
    let with_version = name.replace(version, "{version}");
    for s in spellings {
        let lower = with_version.to_ascii_lowercase();
        let hits: Vec<usize> = lower.match_indices(s).map(|(i, _)| i).collect();
        if let [at] = hits[..] {
            let spelled = &with_version[at..at + s.len()];
            let tpl = format!(
                "{}{{arch}}{}",
                &with_version[..at],
                &with_version[at + s.len()..]
            );
            return Some((tpl, spelled.to_string()));
        }
    }
    None
}

fn release_url(
    owner: &str,
    repo: &str,
    tag_tpl: &str,
    tpl: &str,
    version: &str,
    arch: &str,
) -> String {
    format!("https://github.com/{owner}/{repo}/releases/download/{tag_tpl}/{tpl}")
        .replace("{version}", version)
        .replace("{arch}", arch)
}

/// The release's one checksum file (`*checksums*`, `SHA256SUMS`): its URL as a pattern, and
/// its URL.
fn checksums_file(
    assets: &[Asset],
    version: &str,
    owner: &str,
    repo: &str,
    tag_tpl: &str,
) -> Option<(String, String)> {
    let found: Vec<&Asset> = assets
        .iter()
        .filter(|a| {
            let l = a.name.to_ascii_lowercase();
            (l.contains("checksums") || l.starts_with("sha256sums"))
                && !l.ends_with(".sig")
                && !l.ends_with(".pem")
                && !l.ends_with(".asc")
        })
        .collect();
    let [a] = found[..] else { return None };
    let tpl = a.name.replace(version, "{version}");
    let url = format!("https://github.com/{owner}/{repo}/releases/download/{tag_tpl}/{tpl}");
    (url.replace("{version}", version) == a.url).then(|| (url, a.url.clone()))
}

/// Whether a checksum file lists `name` with its SHA-256.
fn listed_in(sums: &Document, name: &str, sha256: &str) -> bool {
    String::from_utf8_lossy(&sums.bytes).lines().any(|l| {
        let mut parts = l.split_whitespace();
        parts.next().is_some_and(|h| h.eq_ignore_ascii_case(sha256))
            && parts
                .next()
                .is_some_and(|n| n.trim_start_matches('*') == name)
    })
}

/// What an asset holds: its programs for the target (paths, under its one top directory when
/// it has one) and its license files.
struct Opened {
    top_dir: bool,
    programs: Vec<String>,
    licenses: Vec<String>,
}

impl Opened {
    /// A license file at the top, or beside the program (where the build takes them from).
    fn licensed(&self, run: &str) -> bool {
        let dir = Path::new(run)
            .parent()
            .map(|d| d.to_string_lossy().into_owned());
        self.licenses.iter().any(|l| {
            let at = Path::new(l)
                .parent()
                .map(|d| d.to_string_lossy().into_owned());
            at.as_deref().unwrap_or("").is_empty() || at == dir
        })
    }
}

/// Opens an asset under `dir`: an archive with the builder's limits (its one top directory
/// left out, as `strip_top_dir` does), or a single, perhaps compressed, program named after
/// the repository. The programs are the files [`cant_build::check_program`] takes for `key`.
fn open(doc: &Document, dir: &Path, key: &str, repo: &str) -> Result<Opened, ImportError> {
    let io = |e: std::io::Error| ImportError(format!("{}: {e}", dir.display()));
    let failed = |e: String| ImportError(format!("{}: {e}", doc.url));
    std::fs::create_dir_all(dir).map_err(io)?;
    let file = dir.join("asset");
    std::fs::write(&file, &doc.bytes).map_err(io)?;
    let out = dir.join("out");
    let kind = archive::kind(&doc.url);
    let (top_dir, candidates, licenses) = match kind {
        Kind::Tar(_) | Kind::Zip => {
            let top = archive::top_dir(&file, kind).map_err(failed)?;
            let licenses = std::cell::RefCell::new(Vec::new());
            // Files without an ending may be programs; license files are noted, not written.
            let u = archive::unpack(&file, kind, top.as_deref(), &out, |p| {
                if is_license_name(p) {
                    licenses.borrow_mut().push(p.to_string());
                    return false;
                }
                !base_name(p).contains('.')
            })
            .map_err(failed)?;
            (top.is_some(), u.files, licenses.into_inner())
        }
        Kind::Compressed(c) => {
            archive::place_compressed(&file, c, &out.join(repo)).map_err(failed)?;
            (false, vec![repo.to_string()], Vec::new())
        }
        Kind::Plain => {
            archive::place_plain(&file, &out.join(repo)).map_err(failed)?;
            (false, vec![repo.to_string()], Vec::new())
        }
    };
    let mut programs: Vec<String> = candidates
        .into_iter()
        .filter(|p| cant_build::check_program(&out.join(p), key).is_ok())
        .collect();
    programs.sort();
    Ok(Opened {
        top_dir,
        programs,
        licenses,
    })
}

/// Which of an asset's programs to run.
enum Choice {
    One(String),
    Several(Vec<String>),
    Missing(String),
}

/// The override's program, else the one named after the repository, else the only one.
fn choose(o: &Opened, repo: &str, program: Option<&str>) -> Choice {
    if let Some(p) = program {
        return if o.programs.iter().any(|x| x == p) {
            Choice::One(p.to_string())
        } else {
            Choice::Missing(format!(
                "the override's program `{p}` is not a program there"
            ))
        };
    }
    let named: Vec<&String> = o.programs.iter().filter(|p| base_name(p) == repo).collect();
    match (named.as_slice(), o.programs.as_slice()) {
        ([one], _) => Choice::One((*one).clone()),
        (_, [only]) => Choice::One(only.clone()),
        (_, []) => Choice::Missing("no program for this platform in the asset".into()),
        (_, all) => Choice::Several(all.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use serde_json::json;

    use super::*;
    use crate::plan::{Ruleset, RuntimeTable, Status, TargetSet, plan_import};
    use crate::source::FixtureSource;

    /// A 64-bit ELF executable header for `machine` (62 amd64, 183 arm64).
    fn elf(machine: u16) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[6] = 1;
        h[16..18].copy_from_slice(&2u16.to_le_bytes());
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h
    }

    fn mac() -> Vec<u8> {
        cant_pack::macho::fixture::arm64_program()
    }

    /// A member: (path, executable, contents).
    type Member = (String, bool, Vec<u8>);

    fn tar_gz(members: &[Member]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, exec, data) in members {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(if *exec { 0o755 } else { 0o644 });
            b.append_data(&mut h, path, &data[..]).expect("member");
        }
        b.into_inner().expect("tar").finish().expect("gz")
    }

    fn zip(members: &[Member]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (path, exec, data) in members {
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .unix_permissions(if *exec { 0o755 } else { 0o644 });
            z.start_file(path, opts).expect("member");
            z.write_all(data).expect("write");
        }
        z.finish().expect("zip").into_inner()
    }

    fn m(path: &str, exec: bool, data: Vec<u8>) -> Member {
        (path.to_string(), exec, data)
    }

    /// A release of `o/tool` at `tag` on a fake GitHub: its assets (name, bytes), the release
    /// document (`edit` changes it), the repository's (with an MIT license unless `license` is
    /// None) and the license's.
    struct Release {
        tag: String,
        assets: Vec<(String, Vec<u8>)>,
        license: Option<&'static str>,
        checksums: bool,
    }

    fn goreleaser() -> Release {
        let ar =
            |bin: Vec<u8>| tar_gz(&[m("tool", true, bin), m("LICENSE", false, b"MIT".to_vec())]);
        Release {
            tag: "v1.2.3".into(),
            assets: vec![
                ("tool_Linux_x86_64.tar.gz".into(), ar(elf(62))),
                ("tool_Linux_arm64.tar.gz".into(), ar(elf(183))),
                ("tool_Linux_i386.tar.gz".into(), ar(elf(3))),
                ("tool_Darwin_arm64.tar.gz".into(), ar(mac())),
                ("tool_Darwin_x86_64.tar.gz".into(), ar(mac())),
                (
                    "tool_Windows_x86_64.zip".into(),
                    zip(&[m("tool.exe", true, vec![1])]),
                ),
                ("tool_1.2.3_linux_amd64.deb".into(), vec![2]),
                ("tool_Linux_x86_64.tar.gz.sig".into(), vec![3]),
            ],
            license: Some("MIT"),
            checksums: true,
        }
    }

    const BASE: &str = "https://github.com/o/tool/releases/download";

    fn publish(rel: &Release, edit: impl FnOnce(&mut Value)) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("documents")).expect("mkdir");
        let mut index = BTreeMap::new();
        let mut put = |url: String, bytes: &[u8]| {
            let h = crate::sha256_hex(bytes);
            std::fs::write(dir.path().join("documents").join(&h), bytes).expect("doc");
            index.insert(url, h);
        };
        let mut assets: Vec<(String, Vec<u8>)> = rel.assets.clone();
        if rel.checksums {
            let version = rel.tag.trim_start_matches('v');
            let sums: String = assets
                .iter()
                .map(|(n, b)| format!("{}  {n}\n", crate::sha256_hex(b)))
                .collect();
            assets.push((format!("tool_{version}_checksums.txt"), sums.into_bytes()));
        }
        let mut list = Vec::new();
        for (name, bytes) in &assets {
            let url = format!("{BASE}/{}/{name}", rel.tag);
            list.push(json!({"name": name, "browser_download_url": url,
                "digest": format!("sha256:{}", crate::sha256_hex(bytes))}));
            put(url, bytes);
        }
        let mut doc = json!({"tag_name": rel.tag, "immutable": true, "prerelease": false,
            "assets": list});
        edit(&mut doc);
        put(
            format!("{API}/o/tool/releases/tags/{}", rel.tag),
            &serde_json::to_vec(&doc).expect("json"),
        );
        put(
            format!("{API}/o/tool/releases/latest"),
            &serde_json::to_vec(&json!({"tag_name": rel.tag})).expect("json"),
        );
        let repo = json!({"full_name": "o/tool", "description": "A tool",
            "homepage": "https://tool.test",
            "license": rel.license.map(|l| json!({"spdx_id": l}))});
        put(
            format!("{API}/o/tool"),
            &serde_json::to_vec(&repo).expect("json"),
        );
        if let Some(l) = rel.license {
            let lic = json!({"license": {"spdx_id": l, "name": "Some License"},
                "download_url": format!("https://raw.githubusercontent.com/o/tool/{}/LICENSE", rel.tag)});
            put(
                format!("{API}/o/tool/license?ref={}", rel.tag),
                &serde_json::to_vec(&lic).expect("json"),
            );
        }
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::to_vec(&index).expect("json"),
        )
        .expect("index");
        dir
    }

    fn run_with(dir: &Path, r: &str, o: &Overrides) -> Result<PackageDescriptor, ImportError> {
        let src = FixtureSource::open(dir).expect("fixture");
        let scratch = tempfile::tempdir().expect("scratch");
        describe(&PackageRef::parse(r).expect("ref"), &src, scratch.path(), o)
    }

    fn run(rel: &Release) -> PackageDescriptor {
        let dir = publish(rel, |_| {});
        run_with(
            dir.path(),
            &format!("github://o/tool@{}", rel.tag),
            &Overrides::none(),
        )
        .expect("descriptor")
    }

    fn codes(d: &PackageDescriptor) -> Vec<Code> {
        d.diagnostics.iter().map(|g| g.code).collect()
    }

    fn overrides(body: &str) -> Overrides {
        Overrides::parse(&format!(
            "[[override]]\npackage = \"github://o/tool\"\nversions = \"*\"\ntargets = [\"linux/amd64\", \"linux/arm64\", \"darwin/arm64\"]\n{body}\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n"
        ))
        .expect("overrides")
    }

    #[test]
    fn a_goreleaser_release_is_laid_out_per_os() {
        let d = run(&goreleaser());
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
        let b = d.binary.as_ref().expect("layout");
        assert_eq!(b.version, "1.2.3");
        let linux = b.linux.as_ref().expect("linux");
        assert_eq!(
            linux.url,
            format!("{BASE}/v{{version}}/tool_Linux_{{arch}}.tar.gz")
        );
        assert_eq!(
            linux.arch,
            [
                ("amd64".into(), "x86_64".into()),
                ("arm64".into(), "arm64".into())
            ]
            .into()
        );
        assert_eq!(
            linux.checksums.as_deref(),
            Some(format!("{BASE}/v{{version}}/tool_{{version}}_checksums.txt").as_str())
        );
        assert_eq!((linux.run.as_str(), linux.strip_top_dir), ("tool", false));
        let darwin = b.darwin.as_ref().expect("darwin");
        assert_eq!(
            darwin.url,
            format!("{BASE}/v{{version}}/tool_Darwin_{{arch}}.tar.gz")
        );
        assert_eq!(b.license_url, None, "the archives ship their license");
        assert_eq!(
            b.source_url.as_deref(),
            Some("https://github.com/o/tool/archive/refs/tags/v{version}.tar.gz")
        );
        assert_eq!(d.artifacts.len(), 3);
        assert_eq!(d.license.spdx.as_deref(), Some("MIT"));
        assert_eq!(d.description.as_deref(), Some("A tool"));
        assert_eq!(d.upstream.homepage.as_deref(), Some("https://tool.test"));
        assert!(!d.mutable && !d.prerelease);
        assert_eq!(d.entry_points[0].name, "tool");

        // Planned: ready, and the draft is a Canfile cant build reads.
        let p = plan_import(
            &PackageRef::parse("github://o/tool@v1.2.3").expect("ref"),
            &d,
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse("linux/amd64 linux/arm64 darwin/arm64").expect("targets"),
            &RuntimeTable::builtin(),
        )
        .expect("plan");
        assert_eq!(p.status, Status::ReadyForLock, "{:?}", p.reasons);
        cant_build::canfile::parse(
            &p.canfile.expect("draft"),
            cant_build::canfile::Options::default(),
        )
        .expect("a Canfile");
    }

    #[test]
    fn a_wrapped_release_strips_its_top_directory_and_points_to_its_license() {
        let linux = |arch: &str, bin: Vec<u8>| {
            tar_gz(&[
                m(&format!("tool_2.0_linux_{arch}/bin/tool"), true, bin),
                m(
                    &format!("tool_2.0_linux_{arch}/share/man/tool.1"),
                    false,
                    vec![],
                ),
            ])
        };
        let rel = Release {
            tag: "2.0".into(),
            assets: vec![
                (
                    "tool_2.0_linux_amd64.tar.gz".into(),
                    linux("amd64", elf(62)),
                ),
                (
                    "tool_2.0_linux_arm64.tar.gz".into(),
                    linux("arm64", elf(183)),
                ),
                (
                    "tool_2.0_macOS_arm64.zip".into(),
                    zip(&[m("tool_2.0_macOS_arm64/bin/tool", true, mac())]),
                ),
            ],
            license: Some("Apache-2.0"),
            checksums: false,
        };
        let d = run(&rel);
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
        let b = d.binary.as_ref().expect("layout");
        assert_eq!(b.version, "2.0");
        let linux = b.linux.as_ref().expect("linux");
        // A tag without a `v`: the version is the tag.
        assert_eq!(
            linux.url,
            format!("{BASE}/{{version}}/tool_{{version}}_linux_{{arch}}.tar.gz")
        );
        assert_eq!(
            (linux.run.as_str(), linux.strip_top_dir),
            ("bin/tool", true)
        );
        assert_eq!(linux.checksums, None);
        let darwin = b.darwin.as_ref().expect("darwin");
        assert_eq!(
            darwin.url,
            format!("{BASE}/{{version}}/tool_{{version}}_macOS_{{arch}}.zip")
        );
        assert!(darwin.strip_top_dir);
        assert_eq!(
            b.license_url.as_deref(),
            Some("https://raw.githubusercontent.com/o/tool/2.0/LICENSE")
        );
        assert_eq!(d.license.spdx.as_deref(), Some("Apache-2.0"));
    }

    #[test]
    fn the_latest_release_chooses_the_tag_and_states_are_kept() {
        let dir = publish(&goreleaser(), |doc| {
            doc["immutable"] = json!(false);
            doc["prerelease"] = json!(true);
        });
        let d = run_with(dir.path(), "github://o/tool", &Overrides::none()).expect("descriptor");
        assert_eq!(d.resolved_version, "v1.2.3");
        assert_eq!(d.requested_version, None);
        assert!(d.mutable && d.prerelease);
        // A tag GitHub calls latest must be one git allows.
        let dir = publish(&goreleaser(), |_| {});
        let latest = format!("{API}/o/tool/releases/latest");
        rewrite(dir.path(), &latest, &json!({"tag_name": "a..b"}));
        let e = run_with(dir.path(), "github://o/tool", &Overrides::none()).expect_err("bad tag");
        assert!(e.0.contains("not a tag git allows"), "{}", e.0);
        rewrite(dir.path(), &latest, &json!({}));
        let e = run_with(dir.path(), "github://o/tool", &Overrides::none()).expect_err("no tag");
        assert!(e.0.contains("no tag_name"), "{}", e.0);
    }

    /// Replaces the fixture's document at `url`.
    fn rewrite(dir: &Path, url: &str, v: &Value) {
        let bytes = serde_json::to_vec(v).expect("json");
        let h = crate::sha256_hex(&bytes);
        std::fs::write(dir.join("documents").join(&h), &bytes).expect("doc");
        let path = dir.join("index.json");
        let mut index: BTreeMap<String, String> =
            serde_json::from_slice(&std::fs::read(&path).expect("index")).expect("json");
        index.insert(url.into(), h);
        std::fs::write(&path, serde_json::to_vec(&index).expect("json")).expect("index");
    }

    #[test]
    fn ambiguous_assets_are_settled_by_a_reviewed_override() {
        let mut rel = goreleaser();
        let musl = tar_gz(&[m("tool", true, elf(62)), m("LICENSE", false, vec![])]);
        rel.assets
            .push(("tool_Linux_x86_64_musl.tar.gz".into(), musl));
        let d = run(&rel);
        assert_eq!(codes(&d), [Code::AssetAmbiguous]);
        assert!(
            d.diagnostics[0]
                .detail
                .starts_with("linux/amd64: 2 assets fit")
        );
        assert!(!d.artifacts.iter().any(|a| a.platform == "linux/amd64"));

        let dir = publish(&rel, |_| {});
        let o = overrides("assets = { \"linux/amd64\" = \"tool_Linux_x86_64.tar.gz\" }");
        let d = run_with(dir.path(), "github://o/tool@v1.2.3", &o).expect("descriptor");
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
        // An asset the release hasn't.
        let o = overrides("assets = { \"linux/arm64\" = \"nope.tar.gz\" }");
        let d = run_with(dir.path(), "github://o/tool@v1.2.3", &o).expect("descriptor");
        assert!(
            d.diagnostics
                .iter()
                .any(|g| g.detail.contains("the override names `nope.tar.gz`")),
            "{:?}",
            d.diagnostics
        );
        // Another tag's override doesn't apply.
        let o = Overrides::parse(
            "[[override]]\npackage = \"github://o/tool\"\nversions = \"v9\"\ntargets = [\"linux/amd64\"]\nassets = { \"linux/amd64\" = \"tool_Linux_x86_64.tar.gz\" }\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n",
        )
        .expect("overrides");
        let d = run_with(dir.path(), "github://o/tool@v1.2.3", &o).expect("descriptor");
        assert_eq!(codes(&d), [Code::AssetAmbiguous]);
    }

    #[test]
    fn programs_are_chosen_by_name_by_override_or_alone() {
        // Two programs, none named after the repository: every one is an entry point.
        let two = |bin: Vec<u8>| {
            tar_gz(&[
                m("a", true, bin.clone()),
                m("b", true, bin),
                m("LICENSE", false, vec![]),
            ])
        };
        let rel = Release {
            tag: "v1.0".into(),
            assets: vec![("tool_linux_amd64.tar.gz".into(), two(elf(62)))],
            license: Some("MIT"),
            checksums: false,
        };
        let dir = publish(&rel, |_| {});
        let d = run_with(dir.path(), "github://o/tool@v1.0", &Overrides::none()).expect("d");
        let names: Vec<&str> = d.entry_points.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        // The override's program; one that isn't there.
        let d = run_with(
            dir.path(),
            "github://o/tool@v1.0",
            &overrides("program = \"b\""),
        )
        .expect("d");
        assert_eq!(d.entry_points[0].target, "b");
        let d = run_with(
            dir.path(),
            "github://o/tool@v1.0",
            &overrides("program = \"c\""),
        )
        .expect("d");
        assert_eq!(codes(&d), [Code::EntrypointMissing]);
        assert!(d.binary.is_none());

        // No program for the platform (an arm64 build in the amd64 asset).
        let rel = Release {
            tag: "v1.0".into(),
            assets: vec![(
                "tool_linux_amd64.tar.gz".into(),
                tar_gz(&[m("tool", true, elf(183))]),
            )],
            license: None,
            checksums: false,
        };
        let d = run(&rel);
        assert_eq!(codes(&d), [Code::EntrypointMissing]);
        assert_eq!(d.license, License::default());
    }

    #[test]
    fn every_target_needs_the_program_and_one_pattern() {
        let mut rel = goreleaser();
        // arm64's archive lacks the program; macOS has it elsewhere, under the same name.
        rel.assets[1].1 = tar_gz(&[m("other", true, elf(183))]);
        rel.assets[3].1 = tar_gz(&[m("bin/tool", true, mac()), m("LICENSE", false, vec![])]);
        let d = run(&rel);
        assert_eq!(codes(&d), [Code::AssetAmbiguous]);
        assert!(
            d.diagnostics[0]
                .detail
                .contains("has no program `tool` for this platform")
        );
        let b = d.binary.as_ref().expect("layout");
        assert_eq!(b.darwin.as_ref().expect("darwin").run, "bin/tool");
        assert_eq!(
            b.linux.as_ref().expect("linux").arch,
            [("amd64".into(), "x86_64".into())].into()
        );

        // Names that no one pattern fits.
        let ar = tar_gz(&[m("tool", true, elf(183)), m("LICENSE", false, vec![])]);
        let mut rel = goreleaser();
        rel.assets[1] = ("tool-linux-aarch64.tgz".into(), ar);
        let d = run(&rel);
        assert!(
            d.diagnostics
                .iter()
                .any(|g| g.detail.contains("linux/arm64: no one URL pattern fits")),
            "{:?}",
            d.diagnostics
        );
    }

    #[test]
    fn single_file_programs_and_universal_macos_builds() {
        let gz = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(data).expect("gz");
            e.finish().expect("gz")
        };
        let rel = Release {
            tag: "v3.1.0".into(),
            assets: vec![
                ("tool-linux-x64".into(), elf(62)),
                ("tool-linux-arm64.gz".into(), gz(&elf(183))),
                ("tool-darwin-universal".into(), mac()),
                ("tool.txt".into(), vec![]),
            ],
            license: Some("MIT"),
            checksums: false,
        };
        let d = run(&rel);
        // A plain amd64 program and a gzipped arm64 one: no one pattern, so arm64 is left out.
        assert_eq!(codes(&d), [Code::AssetAmbiguous]);
        assert!(
            d.diagnostics[0]
                .detail
                .contains("linux/arm64: no one URL pattern fits tool-linux-arm64.gz"),
            "{:?}",
            d.diagnostics
        );
        let b = d.binary.as_ref().expect("layout");
        let linux = b.linux.as_ref().expect("linux");
        assert_eq!(linux.run, "tool");
        assert_eq!(
            linux.url,
            format!("{BASE}/v{{version}}/tool-linux-{{arch}}")
        );
        assert_eq!(
            b.darwin.as_ref().expect("darwin").arch,
            [("arm64".into(), "universal".into())].into()
        );
        // Single files ship no license: the repository's is pointed to.
        assert!(b.license_url.is_some());
    }

    #[test]
    fn documents_are_checked() {
        let err = |edit: fn(&mut Value), want: &str| {
            let dir = publish(&goreleaser(), edit);
            let e = run_with(dir.path(), "github://o/tool@v1.2.3", &Overrides::none())
                .expect_err(want)
                .0;
            assert!(e.contains(want), "{want}: {e}");
        };
        err(|d| d["assets"] = json!(null), "no assets");
        err(
            |d| d["assets"][0]["name"] = json!(null),
            "an asset without a name",
        );
        err(
            |d| d["assets"][0]["browser_download_url"] = json!("http://x"),
            "no https:// browser_download_url",
        );
        err(
            |d| d["assets"][0]["digest"] = json!("md5:abc"),
            "isn't a sha256",
        );
        err(
            |d| {
                let a = d["assets"]
                    .as_array_mut()
                    .expect("assets")
                    .iter_mut()
                    .find(|a| a["name"] == "tool_Linux_x86_64.tar.gz")
                    .expect("asset");
                a["digest"] = json!(format!("sha256:{}", "9".repeat(64)));
            },
            "not the release's",
        );
        // No digest (an older release): our own SHA-256 pins it.
        let dir = publish(&goreleaser(), |d| {
            for a in d["assets"].as_array_mut().expect("assets") {
                a.as_object_mut().expect("asset").remove("digest");
            }
        });
        let d = run_with(dir.path(), "github://o/tool@v1.2.3", &Overrides::none()).expect("d");
        assert_eq!(d.artifacts.len(), 3);

        // Another tag's document, a moved repository, a checksums file that lists nothing.
        let dir = publish(&goreleaser(), |d| d["tag_name"] = json!("v9"));
        rewrite(
            dir.path(),
            &format!("{API}/o/tool"),
            &json!({"full_name": "new/tool", "license": {"spdx_id": "NOASSERTION"}}),
        );
        rewrite(
            dir.path(),
            &format!("{API}/o/tool/license?ref=v1.2.3"),
            &json!({"license": {"spdx_id": "NOASSERTION", "name": "Some License"}}),
        );
        let sums = format!("{BASE}/v1.2.3/tool_1.2.3_checksums.txt");
        let bytes = b"0000  nothing\n".to_vec();
        let h = crate::sha256_hex(&bytes);
        std::fs::write(dir.path().join("documents").join(&h), &bytes).expect("doc");
        let path = dir.path().join("index.json");
        let mut index: BTreeMap<String, String> =
            serde_json::from_slice(&std::fs::read(&path).expect("index")).expect("json");
        index.insert(sums, h);
        std::fs::write(&path, serde_json::to_vec(&index).expect("json")).expect("index");
        let d = run_with(dir.path(), "github://o/tool@v1.2.3", &Overrides::none()).expect("d");
        let details: Vec<&str> = d.diagnostics.iter().map(|g| g.detail.as_str()).collect();
        for want in [
            "the release document is of tag v9",
            "the repository document is of new/tool",
            "linux: the checksums file doesn't list every chosen asset",
        ] {
            assert!(
                details.iter().any(|d| d.contains(want)),
                "{want}: {details:?}"
            );
        }
        assert_eq!(d.license.declared.as_deref(), Some("Some License"));
        assert!(
            d.binary
                .as_ref()
                .expect("layout")
                .linux
                .as_ref()
                .expect("l")
                .checksums
                .is_none()
        );

        let e = run_with(dir.path(), "npm://tool", &Overrides::none()).expect_err("npm");
        assert!(e.0.contains("not a github:// reference"));
    }

    #[test]
    fn a_release_for_no_target_has_no_layout() {
        let rel = Release {
            tag: "v1.0".into(),
            assets: vec![(
                "tool_windows_amd64.zip".into(),
                zip(&[m("tool.exe", true, vec![1])]),
            )],
            license: None,
            checksums: false,
        };
        let d = run(&rel);
        assert!(d.binary.is_none() && d.artifacts.is_empty() && d.entry_points.is_empty());
        // The release is the entry points' document then.
        assert_eq!(d.provenance["entry_points"], d.provenance["identity"]);
    }

    #[test]
    fn asset_names_fit_targets_by_documented_patterns() {
        for (name, t, want) in [
            ("tool_Linux_x86_64.tar.gz", "linux/amd64", true),
            ("tool-x86_64-unknown-linux-musl.tar.xz", "linux/amd64", true),
            ("tool-v1-linux-x64.zip", "linux/amd64", true),
            ("tool_linux_amd64", "linux/amd64", true),
            ("tool_1.2.3_linux_amd64", "linux/amd64", true),
            ("tool-aarch64-unknown-linux-gnu.tar.gz", "linux/arm64", true),
            ("tool-aarch64-apple-darwin.tar.gz", "darwin/arm64", true),
            ("tool_macOS_arm64.zip", "darwin/arm64", true),
            ("tool_Linux_x86_64.tar.gz", "linux/arm64", false),
            ("tool_Linux_i386.tar.gz", "linux/amd64", false),
            ("tool_Linux_armv7.tar.gz", "linux/arm64", false),
            ("tool_Windows_x86_64.zip", "linux/amd64", false),
            ("tool_1.2.3_linux_amd64.deb", "linux/amd64", false),
            ("tool_Linux_x86_64.tar.gz.sig", "linux/amd64", false),
            ("tool_linux_amd64.sbom.json", "linux/amd64", false),
            ("tool_checksums_linux_amd64.tar.gz", "linux/amd64", false),
            ("tool_linux_amd64.txt", "linux/amd64", false),
            ("tool_freebsd_amd64.tar.gz", "linux/amd64", false),
            ("tool-linux-amd64-arm64.tar.gz", "linux/amd64", false),
            ("tool_linux_amd64.bin", "linux/amd64", false),
        ] {
            assert_eq!(fits(name, t), want, "{name} {t}");
        }
        assert_eq!(
            pattern("tool_Linux_i386.tar.gz", "1.0", "linux/amd64"),
            None
        );
        assert_eq!(
            pattern("tool_1.0_Linux_X86_64.tar.gz", "1.0", "linux/amd64"),
            Some(("tool_{version}_Linux_{arch}.tar.gz".into(), "X86_64".into()))
        );
    }
}
