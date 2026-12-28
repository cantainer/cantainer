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

/// A request for one document, and the most bytes it may have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaRequest {
    pub url: String,
    pub max_bytes: u64,
}

impl MetaRequest {
    /// A metadata document: at most [`meta::MAX_BYTES`].
    pub fn document(url: impl Into<String>) -> MetaRequest {
        MetaRequest {
            url: url.into(),
            max_bytes: meta::MAX_BYTES,
        }
    }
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
    /// GitHub's REST API (releases, the repository, its license) and the release assets' hosts
    /// (github.com redirects to release-assets.githubusercontent.com).
    pub const GITHUB: LiveSource = LiveSource::pinned(&[
        "api.github.com",
        "github.com",
        "release-assets.githubusercontent.com",
    ]);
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
        let pin = Pin {
            max_bytes: req.max_bytes,
            ..self.pin
        };
        meta::get(&req.url, &pin, &|_| {}).map_err(|e| ImportError(e.to_string()))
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
        if bytes.len() as u64 > req.max_bytes {
            return Err(ImportError(format!(
                "{} is larger than {} bytes",
                req.url, req.max_bytes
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

/// A source that writes what another reads as a fixture directory ([`FixtureSource`]'s
/// layout), so a live run can be replayed offline.
#[derive(Debug)]
pub struct RecordingSource<S> {
    inner: S,
    dir: PathBuf,
    index: std::sync::Mutex<BTreeMap<String, String>>,
}

impl<S: MetadataSource> RecordingSource<S> {
    /// Records into `dir` (created), adding to an index already there.
    pub fn new(inner: S, dir: &Path) -> Result<RecordingSource<S>, ImportError> {
        let docs = dir.join("documents");
        std::fs::create_dir_all(&docs)
            .map_err(|e| ImportError(format!("{}: {e}", docs.display())))?;
        let index = match std::fs::read(dir.join("index.json")) {
            Ok(_) => FixtureSource::open(dir)?.index,
            Err(_) => BTreeMap::new(),
        };
        Ok(RecordingSource {
            inner,
            dir: dir.to_path_buf(),
            index: std::sync::Mutex::new(index),
        })
    }
}

impl<S: MetadataSource> MetadataSource for RecordingSource<S> {
    fn get(&self, req: &MetaRequest) -> Result<Document, ImportError> {
        let d = self.inner.get(req)?;
        let write = |path: &Path, bytes: &[u8]| {
            std::fs::write(path, bytes).map_err(|e| ImportError(format!("{}: {e}", path.display())))
        };
        write(&self.dir.join("documents").join(&d.sha256), &d.bytes)?;
        // A poisoned lock means another get panicked mid-write; the index is still a map.
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index.insert(req.url.clone(), d.sha256.clone());
        // Sorted keys (a BTreeMap), so the same documents give the same index.
        let mut text = serde_json::to_string_pretty(&*index).expect("a map of strings");
        text.push('\n');
        write(&self.dir.join("index.json"), text.as_bytes())?;
        Ok(d)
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
        let req = |u: &str| MetaRequest::document(u);
        let d = src.get(&req(url)).expect("document");
        assert_eq!((d.bytes.as_slice(), d.sha256.as_str()), (TEXT, h.as_str()));
        assert_eq!(d.final_url, url);

        let e = src
            .get(&req("https://registry.npmjs.org/other"))
            .expect_err("not indexed");
        assert!(e.0.contains("not in the fixture's index"), "{e}");
        let e = src.get(&req("https://x.test/gone")).expect_err("no file");
        assert!(e.0.contains("documents"), "{e}");

        // Over the request's cap.
        let small = MetaRequest {
            max_bytes: 4,
            ..req(url)
        };
        let e = src.get(&small).expect_err("too large");
        assert!(e.0.contains("larger than 4 bytes"), "{e}");

        // Recorded again through a recording source: the same index and document.
        let copy = tempfile::tempdir().expect("tempdir");
        let rec = RecordingSource::new(src.clone(), copy.path()).expect("recorder");
        rec.get(&req(url)).expect("recorded");
        assert!(rec.get(&req("https://x.test/none")).is_err());
        let again = FixtureSource::open(copy.path()).expect("replay");
        assert_eq!(again.get(&req(url)).expect("replayed").bytes, TEXT);
        // A second recorder adds to the index already there.
        let rec = RecordingSource::new(src.clone(), copy.path()).expect("recorder");
        assert_eq!(rec.index.lock().expect("lock").len(), 1);
        std::fs::write(copy.path().join("index.json"), "{}x").expect("write");
        assert!(RecordingSource::new(src.clone(), copy.path()).is_err());
        let file = copy.path().join("documents/plain");
        std::fs::write(&file, b"a file").expect("write");
        assert!(RecordingSource::new(src.clone(), &file.join("sub")).is_err());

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
        assert_eq!(
            LiveSource::GITHUB.pin().hosts,
            [
                "api.github.com",
                "github.com",
                "release-assets.githubusercontent.com"
            ]
        );
        assert_eq!(
            LiveSource::MCP_REGISTRY.pin().hosts,
            ["registry.modelcontextprotocol.io"]
        );
        let e = LiveSource::NPM
            .get(&MetaRequest::document("https://pypi.org/pypi/x/json"))
            .expect_err("another adapter's host");
        assert!(e.0.contains("not one of the hosts"), "{e}");
    }

    /// Needs the network: `cargo test -p cant-import -- --ignored live`.
    #[test]
    #[ignore = "needs the network"]
    fn live_npm_reads_a_packument() {
        let d = LiveSource::NPM
            .get(&MetaRequest::document(
                "https://registry.npmjs.org/prettier",
            ))
            .expect("packument");
        assert_eq!(d.sha256, hash(&d.bytes));
    }
}
