//! The Go modules inside a Go program, for its SBOM (design/CANS.md §8, PLAN-MCP-CANS.md 10.3b).
//!
//! A Go program built with modules carries its module list (what `go version -m` prints) in
//! its `.go.buildinfo` data: a 16-byte-aligned header, `\xff Go buildinf:`, then (Go 1.18 and
//! later, flag bit 2) the Go version and the module list as length-prefixed strings. Older
//! layouts, which store pointers instead, aren't read: the program then has no module list.
//!
//! `cant build --lock` records each module with its license, looked up once on deps.dev, so
//! builds read only the lock.

use std::collections::BTreeMap;

use super::canfile::{GoModule, SourceFile};
use super::make::Env;

const MAGIC: &[u8] = b"\xff Go buildinf:";
/// The module list is framed by 16 bytes of sentinel at each end (runtime/debug's `modinfo`).
const SENTINEL: usize = 16;

/// A Go program's modules: the main module (if it has a version) and its dependencies, each
/// as (module path, version, `go.sum` hash). A replaced dependency is the replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    pub go: String,
    pub modules: Vec<(String, String, Option<String>)>,
}

/// Reads the build information of a Go program, or `None` if `bytes` isn't one (or uses the
/// pre-1.18 layout).
pub fn read(bytes: &[u8]) -> Option<BuildInfo> {
    // The marker can also appear elsewhere at a 16-byte boundary (a program that looks for
    // build information carries it as a constant, as `cant` does): the first one that parses
    // as build information is the one.
    (0..bytes.len().saturating_sub(32))
        .step_by(16)
        .filter(|&i| bytes[i..].starts_with(MAGIC))
        .find_map(|start| read_at(bytes, start))
}

/// The build information whose header is at `start`, if it parses as one: inline strings, a
/// Go version, a module list.
fn read_at(bytes: &[u8], start: usize) -> Option<BuildInfo> {
    let header = &bytes[start..start + 32];
    let flags = header[15];
    if flags & 2 == 0 {
        return None;
    }
    let mut rest = &bytes[start + 32..];
    let go = string(&mut rest)?;
    if !go.starts_with(b"go") {
        return None;
    }
    let info = string(&mut rest)?;
    let info = if info.len() > 2 * SENTINEL && info[info.len() - SENTINEL - 1] == b'\n' {
        &info[SENTINEL..info.len() - SENTINEL]
    } else {
        info
    };
    Some(BuildInfo {
        go: String::from_utf8_lossy(go).into_owned(),
        modules: modules(&String::from_utf8_lossy(info)),
    })
}

/// One length-prefixed (unsigned varint) string, advancing `rest`.
fn string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut len: u64 = 0;
    for shift in (0..64).step_by(7) {
        let (&b, tail) = rest.split_first()?;
        *rest = tail;
        len |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            let len = usize::try_from(len).ok()?;
            if len > rest.len() {
                return None;
            }
            let (s, tail) = rest.split_at(len);
            *rest = tail;
            return Some(s);
        }
    }
    None
}

/// The modules of a module list: `mod` (the main module) and `dep` lines, each optionally
/// followed by a `=>` line naming its replacement. A main module without a real version
/// (`(devel)`, built from a checkout) is left out: its license is the program's own.
fn modules(info: &str) -> Vec<(String, String, Option<String>)> {
    let mut out: Vec<(String, String, Option<String>)> = Vec::new();
    for line in info.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            [kind @ ("mod" | "dep"), path, version, rest @ ..] => {
                if *kind == "mod" && !version.starts_with('v') {
                    continue;
                }
                out.push((
                    (*path).to_string(),
                    (*version).to_string(),
                    rest.first().map(|s| (*s).to_string()),
                ));
            }
            ["=>", path, version, rest @ ..] => {
                if let Some(last) = out.last_mut() {
                    *last = (
                        (*path).to_string(),
                        (*version).to_string(),
                        rest.first().map(|s| (*s).to_string()),
                    );
                }
            }
            _ => {}
        }
    }
    out
}

/// deps.dev's API. Debug builds can read a local directory instead
/// (`CANT_BUILD_DEPSDEV=file:///…`, with `CANT_BUILD_ALLOW_FILE_URLS`), so tests don't need
/// the network; a released `cant` always asks api.deps.dev.
fn depsdev_base() -> String {
    match std::env::var("CANT_BUILD_DEPSDEV") {
        Ok(m) if cfg!(debug_assertions) && !m.is_empty() => m.trim_end_matches('/').to_string(),
        _ => "https://api.deps.dev".into(),
    }
}

/// Percent-encodes a path segment (module paths have slashes, versions may have `+`).
fn segment(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A module's license as deps.dev knows it (its SPDX identifiers joined with AND), `None` if
/// it doesn't know the module or names no license.
fn license(env: &Env, path: &str, version: &str) -> Result<Option<String>, String> {
    let url = format!(
        "{}/v3/systems/go/packages/{}/versions/{}",
        depsdev_base(),
        segment(path),
        segment(version)
    );
    let got = match env.fetch(&url, &cant_registry::fetch::Expect::Anything) {
        Ok(got) => got,
        Err(e) if e.contains("HTTP 404") || e.contains("No such file") => return Ok(None),
        Err(e) => return Err(e),
    };
    let text = std::fs::read_to_string(&got.path).map_err(|e| format!("{url}: {e}"))?;
    Ok(licenses_of(&text))
}

/// The license expression in a deps.dev version document.
fn licenses_of(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let ids: Vec<&str> = v["licenses"]
        .as_array()?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .filter(|l| !l.is_empty() && *l != "non-standard")
        .collect();
    match ids.as_slice() {
        [] => None,
        [one] => Some((*one).to_string()),
        many => Some(
            many.iter()
                .map(|l| {
                    if l.contains(' ') {
                        format!("({l})")
                    } else {
                        (*l).to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" AND "),
        ),
    }
}

/// The Go module proxy. Debug builds can read a local directory instead
/// (`CANT_BUILD_GOPROXY=file:///…`, with `CANT_BUILD_ALLOW_FILE_URLS`).
fn goproxy_base() -> String {
    match std::env::var("CANT_BUILD_GOPROXY") {
        Ok(m) if cfg!(debug_assertions) && !m.is_empty() => m.trim_end_matches('/').to_string(),
        _ => "https://proxy.golang.org".into(),
    }
}

/// The proxy's case encoding: each capital letter becomes `!` and its lowercase.
fn proxy_escape(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                format!("!{}", c.to_ascii_lowercase())
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Whether the Go module proxy can serve `version`: a module version (`v1.2.3`,
/// `v0.0.0-2024…-abcdef`, `v2.0.0+incompatible`), not one stamped on a local build (`(devel)`,
/// `v2.4.0+dirty`).
fn on_proxy(version: &str) -> bool {
    version.starts_with('v')
        && version
            .split_once('+')
            .is_none_or(|(_, build)| build == "incompatible")
}

/// Where a module's source is on the Go module proxy (its zip), with the zip's SHA-256.
fn source(env: &Env, path: &str, version: &str) -> Result<SourceFile, String> {
    let url = format!(
        "{}/{}/@v/{}.zip",
        goproxy_base(),
        proxy_escape(path),
        proxy_escape(version)
    );
    let got = env.fetch(&url, &cant_registry::fetch::Expect::Anything)?;
    Ok(SourceFile {
        url,
        sha256: got.sha256,
    })
}

/// What `--lock` learns about a module, once for every architecture.
type Known = BTreeMap<(String, String), (Option<String>, Option<SourceFile>)>;

/// The lock's record of a Go program's modules: licenses, and for copyleft ones and those whose
/// license deps.dev doesn't know, where their source is (design/CANS.md §8). `known` holds what was looked up for other architectures,
/// so each module is asked about once.
pub fn lock(
    env: &Env,
    info: &BuildInfo,
    known: &mut Known,
) -> Result<BTreeMap<String, GoModule>, String> {
    let mut out = BTreeMap::new();
    for (path, version, sum) in &info.modules {
        let key = (path.clone(), version.clone());
        let (license, source) = match known.get(&key) {
            Some(k) => k.clone(),
            None => {
                let l = license(env, path, version)?;
                // A module built from the program's own checkout (`(devel)`, `v2.4.0+dirty`):
                // the proxy has nothing for it, and its source is the program's (the recipe's
                // `source_url`).
                let s = if on_proxy(version) && cant_pack::sbom::needs_source(l.as_deref()) {
                    Some(source(env, path, version)?)
                } else {
                    None
                };
                known.insert(key, (l.clone(), s.clone()));
                (l, s)
            }
        };
        out.insert(
            path.clone(),
            GoModule {
                version: version.clone(),
                sum: sum.clone(),
                license,
                source,
            },
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `.go.buildinfo` blob in the Go 1.18+ layout, at a 16-byte boundary after `pad` bytes.
    fn blob(pad: usize, go: &str, info: &str) -> Vec<u8> {
        let mut b = vec![0u8; pad.next_multiple_of(16)];
        b.extend_from_slice(MAGIC);
        b.push(8); // pointer size
        b.push(2); // flags: inline strings
        b.extend_from_slice(&[0u8; 16]);
        let framed = format!("{}{info}{}", "0".repeat(16), "1".repeat(16));
        for s in [go, framed.as_str()] {
            let mut n = s.len();
            loop {
                let byte = (n & 0x7f) as u8;
                n >>= 7;
                b.push(if n == 0 { byte } else { byte | 0x80 });
                if n == 0 {
                    break;
                }
            }
            b.extend_from_slice(s.as_bytes());
        }
        b.extend_from_slice(&[0u8; 64]);
        b
    }

    const INFO: &str = "path\tgithub.com/acme/tool/cmd/tool\n\
        mod\tgithub.com/acme/tool\tv1.2.3\th1:main=\n\
        dep\tgithub.com/hashicorp/go-version\tv1.9.0\th1:ver=\n\
        dep\tgolang.org/x/sys\tv0.30.0\th1:old=\n\
        =>\tgithub.com/fork/sys\tv0.31.0\th1:new=\n\
        dep\tgithub.com/nosum/x\tv0.1.0\n\
        build\t-compiler=gc\n";

    #[test]
    fn an_earlier_copy_of_the_marker_is_skipped() {
        // The marker as a constant in the program's data, aligned, followed by no build
        // information (here: zeros, then text that isn't a Go version), before the real one.
        let mut bytes = vec![0u8; 64];
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&[8, 2]);
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.extend_from_slice(b"\x05hello");
        bytes.resize(bytes.len().next_multiple_of(16), 0);
        bytes.extend_from_slice(&[0u8; 16]);
        let at = bytes.len();
        bytes.extend_from_slice(MAGIC);
        bytes.push(8);
        bytes.push(0); // flags without inline strings: not this one either
        bytes.resize(bytes.len().next_multiple_of(16), 0);
        bytes.extend_from_slice(&[0u8; 32]);
        assert!(bytes.len() > at);
        let n = bytes.len();
        bytes.extend_from_slice(&blob(0, "go1.25.3", INFO));
        assert_eq!(n % 16, 0);
        let info = read(&bytes).expect("the real one");
        assert_eq!(info.go, "go1.25.3");
        assert_eq!(info.modules.len(), 4);
        // Only the decoy: nothing.
        assert!(read(&bytes[..n]).is_none());
    }

    #[test]
    fn module_lists_are_read_from_go_programs() {
        // A long varint (the module list is over 127 bytes) and an offset past the start.
        let info = read(&blob(1000, "go1.25.3", INFO)).expect("build info");
        assert_eq!(info.go, "go1.25.3");
        let names: Vec<(&str, &str, Option<&str>)> = info
            .modules
            .iter()
            .map(|(p, v, s)| (p.as_str(), v.as_str(), s.as_deref()))
            .collect();
        assert_eq!(
            names,
            [
                ("github.com/acme/tool", "v1.2.3", Some("h1:main=")),
                ("github.com/hashicorp/go-version", "v1.9.0", Some("h1:ver=")),
                ("github.com/fork/sys", "v0.31.0", Some("h1:new=")),
                ("github.com/nosum/x", "v0.1.0", None),
            ]
        );
        // A main module built from a checkout has no version to look up.
        let devel = read(&blob(
            0,
            "go1.25.3",
            "mod\tgithub.com/acme/tool\t(devel)\t\n",
        ))
        .expect("info");
        assert!(devel.modules.is_empty());
    }

    #[test]
    fn other_files_and_old_layouts_have_no_module_list() {
        assert_eq!(read(b"\x7fELF not go at all"), None);
        assert_eq!(read(&[]), None);
        let mut old = blob(0, "go1.17", INFO);
        old[15] = 0; // pointer-based layout
        assert_eq!(read(&old), None);
        // Not 16-byte aligned: not the header.
        let mut shifted = vec![0u8; 3];
        shifted.extend(blob(0, "go1.25.3", INFO));
        assert_eq!(read(&shifted), None);
        // A length running past the end.
        let mut cut = blob(0, "go1.25.3", INFO);
        cut.truncate(40);
        assert_eq!(read(&cut), None);
        let mut endless = vec![0u8; 0];
        endless.extend_from_slice(MAGIC);
        endless.extend_from_slice(&[8, 2]);
        endless.extend_from_slice(&[0u8; 16]);
        endless.extend_from_slice(&[0xff; 20]);
        assert_eq!(read(&endless), None);
    }

    #[test]
    fn deps_dev_answers_become_expressions() {
        assert_eq!(
            licenses_of(r#"{"licenses":["MIT"]}"#).as_deref(),
            Some("MIT")
        );
        assert_eq!(
            licenses_of(r#"{"licenses":["BSD-3-Clause","MPL-2.0"]}"#).as_deref(),
            Some("BSD-3-Clause AND MPL-2.0")
        );
        assert_eq!(
            licenses_of(r#"{"licenses":["MIT OR Apache-2.0","ISC"]}"#).as_deref(),
            Some("(MIT OR Apache-2.0) AND ISC")
        );
        assert_eq!(licenses_of(r#"{"licenses":[]}"#), None);
        assert_eq!(licenses_of(r#"{"licenses":["non-standard"]}"#), None);
        assert_eq!(licenses_of(r#"{}"#), None);
        assert_eq!(licenses_of("not json"), None);
        assert_eq!(segment("github.com/a/b"), "github.com%2Fa%2Fb");
        assert_eq!(segment("v2.4.0+dirty"), "v2.4.0%2Bdirty");
        assert_eq!(
            proxy_escape("github.com/BurntSushi/toml"),
            "github.com/!burnt!sushi/toml"
        );
        assert_eq!(proxy_escape("v1.0.0-RC1"), "v1.0.0-!r!c1");
        for (version, served) in [
            ("v1.2.3", true),
            ("v0.0.0-20240101000000-abcdef123456", true),
            ("v2.0.0+incompatible", true),
            ("(devel)", false),
            ("v2.4.0+dirty", false),
        ] {
            assert_eq!(on_proxy(version), served, "{version}");
        }
    }
}
