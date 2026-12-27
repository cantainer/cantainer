//! Where metadata documents come from (design/CAN-IMPORT.md §4–§5): the registries' own hosts
//! (live) or a recorded directory of documents by hash (fixtures, for replay). Adapters see
//! only a [`MetadataSource`]; the planner sees neither, only the descriptor.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cant_registry::meta::{self, Pin};

pub use cant_registry::meta::Document;

/// A failure to get a document: a refused URL, the network, a fixture that doesn't match.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ImportError(pub String);

/// A request for one document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaRequest {
    pub url: String,
}

/// Bounded, replayable metadata.
pub trait MetadataSource {
    fn get(&self, req: &MetaRequest) -> Result<Document, ImportError>;
}

/// The registries' own hosts, one pin per adapter: a live source reads nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveSource {
    pin: Pin,
}

impl LiveSource {
    /// npm's registry.
    pub const NPM: LiveSource = LiveSource::pinned(&["registry.npmjs.org"]);
    /// PyPI's JSON and Simple APIs, and its file host (wheel metadata, PEP 658).
    pub const PYPI: LiveSource = LiveSource::pinned(&["pypi.org", "files.pythonhosted.org"]);
    /// GitHub's REST API (releases and their assets' digests).
    pub const GITHUB: LiveSource = LiveSource::pinned(&["api.github.com"]);
    /// The official MCP Registry, read only as pointers (CAN-IMPORT.md §9.5).
    pub const MCP_REGISTRY: LiveSource = LiveSource::pinned(&["registry.modelcontextprotocol.io"]);

    const fn pinned(hosts: &'static [&'static str]) -> LiveSource {
        LiveSource {
            pin: Pin {
                hosts,
                max_bytes: meta::MAX_BYTES,
            },
        }
    }

    pub fn pin(&self) -> &Pin {
        &self.pin
    }
}

impl MetadataSource for LiveSource {
    fn get(&self, req: &MetaRequest) -> Result<Document, ImportError> {
        meta::get(&req.url, &self.pin, &|_| {}).map_err(|e| ImportError(e.to_string()))
    }
}

/// A recorded set of documents: `index.json` maps each URL to the sha256 of its bytes, kept
/// at `documents/<sha256>`. Every read hashes the file again; a URL the index doesn't name is
/// an error, never a fallback to the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureSource {
    dir: PathBuf,
    index: BTreeMap<String, String>,
}

impl FixtureSource {
    pub fn open(dir: &Path) -> Result<FixtureSource, ImportError> {
        let path = dir.join("index.json");
        let bytes =
            std::fs::read(&path).map_err(|e| ImportError(format!("{}: {e}", path.display())))?;
        let index: BTreeMap<String, String> = serde_json::from_slice(&bytes)
            .map_err(|e| ImportError(format!("{}: {e}", path.display())))?;
        if let Some((url, hash)) = index.iter().find(|(_, h)| !crate::descriptor::sha256(h)) {
            return Err(ImportError(format!(
                "{}: `{url}` maps to `{hash}`, not a sha256",
                path.display()
            )));
        }
        Ok(FixtureSource {
            dir: dir.to_path_buf(),
            index,
        })
    }
}

impl MetadataSource for FixtureSource {
    fn get(&self, req: &MetaRequest) -> Result<Document, ImportError> {
        let hash = self
            .index
            .get(&req.url)
            .ok_or_else(|| ImportError(format!("{}: not in the fixture's index", req.url)))?;
        let path = self.dir.join("documents").join(hash);
        let bytes =
            std::fs::read(&path).map_err(|e| ImportError(format!("{}: {e}", path.display())))?;
        let got = crate::sha256_hex(&bytes);
        if &got != hash {
            return Err(ImportError(format!(
                "{}: the fixture's document hashes to {got}, not {hash}",
                req.url
            )));
        }
        Ok(Document {
            url: req.url.clone(),
            final_url: req.url.clone(),
            bytes,
            sha256: got,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = b"{\"name\":\"prettier\"}\n";

    fn hash(b: &[u8]) -> String {
        crate::sha256_hex(b)
    }

    fn fixture(dir: &Path, index: &str, docs: &[(&str, &[u8])]) {
        std::fs::create_dir_all(dir.join("documents")).expect("mkdir");
        std::fs::write(dir.join("index.json"), index).expect("index");
        for (name, bytes) in docs {
            std::fs::write(dir.join("documents").join(name), bytes).expect("doc");
        }
    }

    #[test]
    fn a_fixture_gives_its_documents_by_url_and_checks_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let h = hash(TEXT);
        let url = "https://registry.npmjs.org/prettier";
        fixture(
            dir.path(),
            &format!(
                r#"{{"{url}": "{h}", "https://x.test/gone": "{}"}}"#,
                "0".repeat(64)
            ),
            &[(&h, TEXT)],
        );
        let src = FixtureSource::open(dir.path()).expect("open");
        let req = |u: &str| MetaRequest { url: u.into() };
        let d = src.get(&req(url)).expect("document");
        assert_eq!((d.bytes.as_slice(), d.sha256.as_str()), (TEXT, h.as_str()));
        assert_eq!(d.final_url, url);

        let e = src
            .get(&req("https://registry.npmjs.org/other"))
            .expect_err("not indexed");
        assert!(e.0.contains("not in the fixture's index"), "{e}");
        let e = src.get(&req("https://x.test/gone")).expect_err("no file");
        assert!(e.0.contains("documents"), "{e}");

        // Changed after recording: refused.
        std::fs::write(dir.path().join("documents").join(&h), b"tampered").expect("write");
        let e = src.get(&req(url)).expect_err("tampered");
        assert!(e.0.contains(&format!("not {h}")), "{e}");
    }

    #[test]
    fn a_malformed_fixture_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let e = FixtureSource::open(dir.path()).expect_err("no index");
        assert!(e.0.contains("index.json"), "{e}");
        fixture(dir.path(), "[1, 2]", &[]);
        assert!(FixtureSource::open(dir.path()).is_err());
        fixture(dir.path(), r#"{"https://x.test/a": "abc"}"#, &[]);
        let e = FixtureSource::open(dir.path()).expect_err("bad hash");
        assert!(e.0.contains("not a sha256"), "{e}");
    }

    #[test]
    fn live_sources_read_only_their_own_hosts() {
        assert_eq!(LiveSource::NPM.pin().hosts, ["registry.npmjs.org"]);
        assert_eq!(
            LiveSource::PYPI.pin().hosts,
            ["pypi.org", "files.pythonhosted.org"]
        );
        assert_eq!(LiveSource::GITHUB.pin().hosts, ["api.github.com"]);
        assert_eq!(
            LiveSource::MCP_REGISTRY.pin().hosts,
            ["registry.modelcontextprotocol.io"]
        );
        let e = LiveSource::NPM
            .get(&MetaRequest {
                url: "https://pypi.org/pypi/x/json".into(),
            })
            .expect_err("another adapter's host");
        assert!(e.0.contains("not one of the hosts"), "{e}");
    }

    /// Needs the network: `cargo test -p cant-import -- --ignored live`.
    #[test]
    #[ignore = "needs the network"]
    fn live_npm_reads_a_packument() {
        let d = LiveSource::NPM
            .get(&MetaRequest {
                url: "https://registry.npmjs.org/prettier".into(),
            })
            .expect("packument");
        assert_eq!(d.sha256, hash(&d.bytes));
    }
}
