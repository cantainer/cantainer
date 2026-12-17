//! A can as an OCI image layout directory (`git.can/`): `oci-layout`, `index.json` and
//! `blobs/sha256/…`. The registry code will move the same blobs (spec §2).
//!
//! The OCI types here are the small subset a can uses, written out rather than taken from a
//! crate: the reader checks every field it relies on, and the core `cant` stays free of the
//! larger OCI dependency until registry support needs it.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use cant_store::Digest;
use serde::{Deserialize, Serialize};

use crate::Error;

pub const ARTIFACT_TYPE: &str = "application/vnd.cantainer.can.v1";
pub const CONFIG_MEDIA_TYPE: &str = "application/vnd.cantainer.can.manifest.v1+toml";
pub const FILE_MEDIA_TYPE: &str = "application/vnd.cantainer.can.file.v1";
/// One file, gzip-compressed (format 2). The descriptor's digest is the compressed blob's; the
/// file's own digest is in [`FILE_DIGEST_ANNOTATION`].
pub const FILE_GZIP_MEDIA_TYPE: &str = "application/vnd.cantainer.can.file.v1+gzip";
/// On a compressed layer: the SHA-256 of what it decompresses to (the file, or the bundle), as
/// the tree names it.
pub const FILE_DIGEST_ANNOTATION: &str = "org.cantainer.file.digest";
/// One file, xz-compressed (format 4); otherwise as [`FILE_GZIP_MEDIA_TYPE`].
pub const FILE_XZ_MEDIA_TYPE: &str = "application/vnd.cantainer.can.file.v1+xz";
/// A bundle, xz-compressed (format 4); otherwise as [`BUNDLE_GZIP_MEDIA_TYPE`].
pub const BUNDLE_XZ_MEDIA_TYPE: &str = "application/vnd.cantainer.can.bundle.v1+xz";
/// The can format `cant pack` writes, and the newest it reads.
pub const FORMAT: &str = "4";
/// The formats this `cant` reads: 2 added compressed files, 3 bundles (and compressed ones),
/// 4 xz compression.
pub const FORMATS: &[&str] = &["1", "2", "3", "4"];
/// The memory an xz blob may make the decoder use, in KiB. `cant pack` writes at most a
/// 64 MiB dictionary (preset 9), which needs about 65 MiB.
pub const XZ_MEMORY_LIMIT_KIB: u32 = 256 * 1024;
pub const BUNDLE_MEDIA_TYPE: &str = "application/vnd.cantainer.can.bundle.v1";
/// A bundle, gzip-compressed (format 3); [`FILE_DIGEST_ANNOTATION`] names the bundle's own
/// (uncompressed) digest, which the tree's bundle references use.
pub const BUNDLE_GZIP_MEDIA_TYPE: &str = "application/vnd.cantainer.can.bundle.v1+gzip";
pub const SBOM_MEDIA_TYPE: &str = "application/vnd.cyclonedx+json";
pub const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const FORMAT_ANNOTATION: &str = "org.cantainer.can.format";
pub const REF_ANNOTATION: &str = "org.opencontainers.image.ref.name";

/// xz at its best preset (9), with the dictionary no larger than the file needs: the file's
/// size rounded up to a power of two (at least 4 KiB, at most the preset's 64 MiB). A larger
/// dictionary gains nothing on a smaller file, and the encoder allocates all of it.
pub fn xz_options(size: u64) -> lzma_rust2::XzOptions {
    let mut o = lzma_rust2::XzOptions::with_preset(9);
    let fits = u32::try_from(size.max(4096).next_power_of_two()).unwrap_or(u32::MAX);
    o.lzma_options.dict_size = o.lzma_options.dict_size.min(fits);
    o
}

/// Files larger than this are sampled before compressing (see [`incompressible`]).
const SAMPLE_ABOVE: u64 = 64 << 20;
/// How many slices are sampled, and the size of each.
const SAMPLES: u64 = 8;
const SAMPLE: usize = 256 << 10;

/// True if a file over `above` bytes won't shrink: eight slices, one from the middle of each
/// eighth of the file, compressed together with the same preset save less than a tenth. A
/// model's weights or a compressed archive then skip a full xz pass whose result would be
/// thrown away (minutes for hundreds of MB). The slices stay away from the file's start, whose
/// header (a GGUF's tokenizer, megabytes of text) compresses when the rest doesn't. The answer
/// depends only on the file's bytes, so packing stays reproducible. Smaller files always get
/// the full pass and its exact check.
fn incompressible(source: &Path, size: u64, above: u64) -> io::Result<bool> {
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    let part = size / SAMPLES;
    if size <= above || part < SAMPLE as u64 {
        return Ok(false);
    }
    let file = std::fs::File::open(source)?;
    let mut sample = vec![0u8; SAMPLES as usize * SAMPLE];
    for (i, slice) in sample.as_chunks_mut::<SAMPLE>().0.iter_mut().enumerate() {
        let at = i as u64 * part + (part - SAMPLE as u64) / 2;
        file.read_exact_at(slice, at)?;
    }
    let mut xz = lzma_rust2::XzWriter::new(Vec::new(), xz_options(sample.len() as u64))?;
    xz.write_all(&sample)?;
    let compressed = xz.finish()?.len();
    Ok(compressed.saturating_mul(10) > sample.len().saturating_mul(9))
}

/// Largest JSON or TOML document (index, manifest, config, tree) read into memory.
const MAX_DOCUMENT: u64 = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Platform {
    pub architecture: String,
    pub os: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl Descriptor {
    pub fn new(media_type: &str, digest: Digest, size: u64) -> Self {
        Descriptor {
            media_type: media_type.into(),
            digest: digest.to_string(),
            size,
            artifact_type: None,
            platform: None,
            annotations: BTreeMap::new(),
        }
    }

    pub(crate) fn parsed_digest(&self) -> Result<Digest, Error> {
        self.digest
            .parse()
            .map_err(|_| Error::Invalid(vec![format!("bad digest `{}`", self.digest)]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageManifest {
    pub schema_version: u32,
    pub media_type: String,
    #[serde(default)]
    pub artifact_type: Option<String>,
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageIndex {
    pub schema_version: u32,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub manifests: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// The OCI name of a Rust architecture name.
fn oci_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other, // riscv64 is the same in both
    }
}

/// The OCI name of a Rust operating-system name (Go's `GOOS`): macOS is `darwin`.
fn oci_os(os: &str) -> &str {
    match os {
        "macos" => "darwin",
        other => other,
    }
}

/// The OCI platform names of this machine.
pub fn this_platform() -> Platform {
    Platform {
        architecture: oci_arch(std::env::consts::ARCH).into(),
        os: oci_os(std::env::consts::OS).into(),
    }
}

fn io_err(path: &Path, e: io::Error) -> Error {
    Error::Io {
        path: path.to_path_buf(),
        source: e,
    }
}

// ---- writing ---------------------------------------------------------------------------------

/// Writes blobs into a new layout directory.
#[derive(Debug)]
pub struct Writer {
    dir: PathBuf,
}

impl Writer {
    /// Creates the layout directory, which must not exist yet.
    pub fn create(dir: &Path) -> Result<Self, Error> {
        std::fs::create_dir(dir).map_err(|e| io_err(dir, e))?;
        std::fs::create_dir_all(dir.join("blobs/sha256")).map_err(|e| io_err(dir, e))?;
        std::fs::write(
            dir.join("oci-layout"),
            "{\"imageLayoutVersion\":\"1.0.0\"}\n",
        )
        .map_err(|e| io_err(dir, e))?;
        Ok(Writer {
            dir: dir.to_path_buf(),
        })
    }

    fn blob_path(&self, d: &Digest) -> PathBuf {
        self.dir.join("blobs/sha256").join(d.hex())
    }

    /// The layout directory being written.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Adds bytes as a blob.
    pub fn put_bytes(&self, media_type: &str, bytes: &[u8]) -> Result<Descriptor, Error> {
        let d = Digest::of_bytes(bytes);
        let path = self.blob_path(&d);
        if !path.exists() {
            std::fs::write(&path, bytes).map_err(|e| io_err(&path, e))?;
        }
        Ok(Descriptor::new(media_type, d, bytes.len() as u64))
    }

    /// Adds a file as an xz-compressed blob when that saves at least a tenth of it, else as
    /// it is. Returns the layer's descriptor and the file's own digest and size (what the tree
    /// records). Compression is deterministic (fixed preset, single-threaded, a dictionary
    /// sized by the file), so the same file always gives the same blob.
    pub fn put_file_compressed(&self, source: &Path) -> Result<(Descriptor, Digest, u64), Error> {
        self.put_compressed(source, FILE_MEDIA_TYPE, FILE_XZ_MEDIA_TYPE)
    }

    /// [`Self::put_file_compressed`] for a bundle (spec §4.3).
    pub fn put_bundle_compressed(&self, source: &Path) -> Result<(Descriptor, Digest, u64), Error> {
        self.put_compressed(source, BUNDLE_MEDIA_TYPE, BUNDLE_XZ_MEDIA_TYPE)
    }

    fn put_compressed(
        &self,
        source: &Path,
        raw_type: &str,
        xz_type: &str,
    ) -> Result<(Descriptor, Digest, u64), Error> {
        use std::io::{Read, Write};
        let (d, size) = self.file_digest(source)?;
        if incompressible(source, size, SAMPLE_ABOVE).map_err(|e| io_err(source, e))? {
            return Ok((self.put_file(raw_type, source)?, d, size));
        }
        let mut input = std::fs::File::open(source).map_err(|e| io_err(source, e))?;
        let tmp = self.dir.join(format!("blobs/.xz-{}", d.hex()));
        let file = std::fs::File::create(&tmp).map_err(|e| io_err(&tmp, e))?;
        let mut xz = lzma_rust2::XzWriter::new(std::io::BufWriter::new(file), xz_options(size))
            .map_err(|e| io_err(&tmp, e))?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = input.read(&mut buf).map_err(|e| io_err(source, e))?;
            if n == 0 {
                break;
            }
            xz.write_all(&buf[..n]).map_err(|e| io_err(&tmp, e))?;
        }
        // The file must not have changed since it was first hashed.
        if Digest::of_file(source).map_err(|e| io_err(source, e))? != d {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Invalid(vec![format!(
                "{} changed while being packed",
                source.display()
            )]));
        }
        xz.finish()
            .and_then(|w| w.into_inner().map_err(std::io::IntoInnerError::into_error))
            .and_then(|f| f.sync_all())
            .map_err(|e| io_err(&tmp, e))?;
        let compressed = std::fs::metadata(&tmp).map_err(|e| io_err(&tmp, e))?.len();
        if compressed.saturating_mul(10) > size.saturating_mul(9) {
            let _ = std::fs::remove_file(&tmp);
            return Ok((self.put_file(raw_type, source)?, d, size));
        }
        let cd = Digest::of_file(&tmp).map_err(|e| io_err(&tmp, e))?;
        let path = self.blob_path(&cd);
        if path.exists() {
            let _ = std::fs::remove_file(&tmp);
        } else {
            std::fs::rename(&tmp, &path).map_err(|e| io_err(&path, e))?;
        }
        let mut desc = Descriptor::new(xz_type, cd, compressed);
        desc.annotations
            .insert(FILE_DIGEST_ANNOTATION.into(), d.to_string());
        Ok((desc, d, size))
    }

    /// A file's digest and size, without storing it.
    fn file_digest(&self, source: &Path) -> Result<(Digest, u64), Error> {
        let d = Digest::of_file(source).map_err(|e| io_err(source, e))?;
        let size = std::fs::metadata(source)
            .map_err(|e| io_err(source, e))?
            .len();
        Ok((d, size))
    }

    /// Adds a file's contents as a blob, returning its descriptor.
    pub fn put_file(&self, media_type: &str, source: &Path) -> Result<Descriptor, Error> {
        let d = Digest::of_file(source).map_err(|e| io_err(source, e))?;
        let path = self.blob_path(&d);
        if !path.exists() {
            std::fs::copy(source, &path).map_err(|e| io_err(source, e))?;
            // The copy keeps the source's mode; blobs are plain data.
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| io_err(&path, e))?;
        }
        // Hash again what was written, in case the source changed while being copied.
        let written = Digest::of_file(&path).map_err(|e| io_err(&path, e))?;
        if written != d {
            return Err(Error::Invalid(vec![format!(
                "{} changed while being packed",
                source.display()
            )]));
        }
        let size = std::fs::metadata(&path)
            .map_err(|e| io_err(&path, e))?
            .len();
        Ok(Descriptor::new(media_type, d, size))
    }

    /// Adds a JSON document as a blob.
    pub fn put_json<T: Serialize>(&self, media_type: &str, value: &T) -> Result<Descriptor, Error> {
        let bytes = serde_json::to_vec(value).map_err(|e| Error::Invalid(vec![e.to_string()]))?;
        self.put_bytes(media_type, &bytes)
    }

    /// Writes `index.json`, which points at the can's index.
    pub fn finish(self, can_index: Descriptor) -> Result<(), Error> {
        let top = ImageIndex {
            schema_version: 2,
            media_type: INDEX_MEDIA_TYPE.into(),
            artifact_type: None,
            manifests: vec![can_index],
            annotations: BTreeMap::new(),
        };
        let bytes =
            serde_json::to_vec_pretty(&top).map_err(|e| Error::Invalid(vec![e.to_string()]))?;
        let path = self.dir.join("index.json");
        std::fs::write(&path, bytes).map_err(|e| io_err(&path, e))
    }
}

// ---- reading ---------------------------------------------------------------------------------

/// A layout directory being read. Every blob is checked against its descriptor.
#[derive(Debug)]
pub struct Reader {
    dir: PathBuf,
}

/// The parts of a can for this platform.
#[derive(Debug)]
pub struct Can {
    pub manifest_digest: Digest,
    pub manifest: ImageManifest,
    pub config: Vec<u8>,
    pub tree: Vec<u8>,
    pub sbom: Vec<u8>,
}

impl Reader {
    pub fn open(dir: &Path) -> Result<Self, Error> {
        let marker = dir.join("oci-layout");
        let text = std::fs::read_to_string(&marker).map_err(|e| io_err(&marker, e))?;
        if !text.contains("\"1.0.0\"") {
            return Err(Error::Invalid(vec![format!(
                "{}: unsupported OCI layout version",
                dir.display()
            )]));
        }
        Ok(Reader {
            dir: dir.to_path_buf(),
        })
    }

    /// Path of a blob in the layout (the digest is validated, so it can't escape `blobs/`).
    pub fn blob_path(&self, digest: &Digest) -> PathBuf {
        self.dir.join("blobs/sha256").join(digest.hex())
    }

    /// Reads a small blob and checks it against the descriptor.
    fn read_doc(&self, desc: &Descriptor) -> Result<Vec<u8>, Error> {
        let d = desc.parsed_digest()?;
        if desc.size > MAX_DOCUMENT {
            return Err(Error::Invalid(vec![format!(
                "{} is too large",
                desc.digest
            )]));
        }
        let path = self.blob_path(&d);
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .map_err(|e| io_err(&path, e))?
            .take(desc.size + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_err(&path, e))?;
        if bytes.len() as u64 != desc.size || Digest::of_bytes(&bytes) != d {
            return Err(Error::Invalid(vec![format!(
                "blob {} doesn't match its descriptor",
                desc.digest
            )]));
        }
        Ok(bytes)
    }

    fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T, Error> {
        serde_json::from_slice(bytes).map_err(|e| Error::Invalid(vec![format!("{what}: {e}")]))
    }

    /// Finds the can's manifest for this machine and reads its small parts.
    pub fn can(&self) -> Result<Can, Error> {
        let index_path = self.dir.join("index.json");
        let top_bytes = std::fs::read(&index_path).map_err(|e| io_err(&index_path, e))?;
        let top: ImageIndex = Self::parse(&top_bytes, "index.json")?;
        let [entry] = top.manifests.as_slice() else {
            return Err(Error::Invalid(vec![
                "index.json must point at exactly one can".into(),
            ]));
        };
        let platform = this_platform();
        let manifest_desc = match entry.media_type.as_str() {
            INDEX_MEDIA_TYPE => {
                let index: ImageIndex = Self::parse(&self.read_doc(entry)?, "can index")?;
                if index.artifact_type.as_deref() != Some(ARTIFACT_TYPE) {
                    return Err(Error::Invalid(vec!["not a can (artifactType)".into()]));
                }
                // Every platform must carry the same manifest (spec §2.1): read them all.
                let mut configs = Vec::with_capacity(index.manifests.len());
                for m in &index.manifests {
                    let doc: ImageManifest = Self::parse(&self.read_doc(m)?, "manifest")?;
                    configs.push(doc.config.digest);
                }
                same_config(&configs, |i| {
                    let doc: ImageManifest =
                        Self::parse(&self.read_doc(&index.manifests[i])?, "manifest")?;
                    self.read_doc(&doc.config)
                })?;
                index
                    .manifests
                    .into_iter()
                    .find(|m| m.platform.as_ref() == Some(&platform))
                    .ok_or_else(|| {
                        Error::Invalid(vec![format!(
                            "this can has no build for {}/{}",
                            platform.os, platform.architecture
                        )])
                    })?
            }
            MANIFEST_MEDIA_TYPE => entry.clone(),
            other => {
                return Err(Error::Invalid(vec![format!(
                    "unexpected media type {other}"
                )]));
            }
        };
        if manifest_desc.media_type != MANIFEST_MEDIA_TYPE {
            return Err(Error::Invalid(vec![
                "platform entry is not an image manifest".into(),
            ]));
        }
        let manifest_bytes = self.read_doc(&manifest_desc)?;
        let manifest: ImageManifest = Self::parse(&manifest_bytes, "manifest")?;
        if manifest.artifact_type.as_deref() != Some(ARTIFACT_TYPE)
            || manifest.config.media_type != CONFIG_MEDIA_TYPE
        {
            return Err(Error::Invalid(vec!["not a can manifest".into()]));
        }
        match manifest
            .annotations
            .get(FORMAT_ANNOTATION)
            .map(String::as_str)
        {
            Some(f) if FORMATS.contains(&f) => {}
            other => {
                return Err(Error::Invalid(vec![format!(
                    "can format {} is not supported (this cant reads formats {}); a newer cant may",
                    other.unwrap_or("(missing)"),
                    FORMATS.join(" and ")
                )]));
            }
        }
        let [tree_desc, sbom_desc, ..] = manifest.layers.as_slice() else {
            return Err(Error::Invalid(vec![
                "a can needs a tree and an SBOM".into(),
            ]));
        };
        if tree_desc.media_type != crate::tree::MEDIA_TYPE
            || sbom_desc.media_type != SBOM_MEDIA_TYPE
        {
            return Err(Error::Invalid(vec![
                "layers 0 and 1 must be the tree and the SBOM".into(),
            ]));
        }
        let config = self.read_doc(&manifest.config)?;
        let tree = self.read_doc(tree_desc)?;
        let sbom = self.read_doc(sbom_desc)?;
        Ok(Can {
            manifest_digest: manifest_desc.parsed_digest()?,
            manifest,
            config,
            tree,
            sbom,
        })
    }
}

impl Reader {
    /// The SBOM of every platform's build, as (platform, SBOM bytes): for checks that must hold
    /// for every build (`cant push`'s source check), not only this machine's.
    pub fn sboms(&self) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let index_path = self.dir.join("index.json");
        let top_bytes = std::fs::read(&index_path).map_err(|e| io_err(&index_path, e))?;
        let top: ImageIndex = Self::parse(&top_bytes, "index.json")?;
        let [entry] = top.manifests.as_slice() else {
            return Err(Error::Invalid(vec![
                "index.json must point at exactly one can".into(),
            ]));
        };
        let manifests = match entry.media_type.as_str() {
            INDEX_MEDIA_TYPE => {
                let index: ImageIndex = Self::parse(&self.read_doc(entry)?, "can index")?;
                index.manifests
            }
            _ => vec![entry.clone()],
        };
        let mut out = Vec::with_capacity(manifests.len());
        for m in &manifests {
            let doc: ImageManifest = Self::parse(&self.read_doc(m)?, "manifest")?;
            let sbom = doc
                .layers
                .iter()
                .find(|l| l.media_type == SBOM_MEDIA_TYPE)
                .ok_or_else(|| Error::Invalid(vec!["a can needs an SBOM".into()]))?;
            let platform = m.platform.as_ref().map_or_else(
                || "this platform".to_string(),
                |p| format!("{}/{}", p.os, p.architecture),
            );
            out.push((platform, self.read_doc(sbom)?));
        }
        Ok(out)
    }
}

/// Refuses a can whose platforms carry different manifests (configs), so what a can may do
/// can't depend on the machine it runs on (spec §2.1). Equal digests settle it; otherwise `read`
/// gives each config's bytes (by position) and they're compared by [`same_rights`].
pub fn same_config(
    config_digests: &[String],
    read: impl FnMut(usize) -> Result<Vec<u8>, Error>,
) -> Result<(), Error> {
    match config_digests.split_first() {
        Some((first, rest)) if rest.iter().any(|d| d != first) => {
            let configs = (0..config_digests.len())
                .map(read)
                .collect::<Result<Vec<_>, _>>()?;
            same_rights(&configs)
        }
        _ => Ok(()),
    }
}

/// Compares the platforms' manifests apart from `[pack]`, which says how each platform's tree
/// was assembled (a darwin build has no Debian copyright files, its libraries have other names)
/// rather than what the can may do (spec §2.1). Names the first top-level field that differs.
pub fn same_rights(configs: &[Vec<u8>]) -> Result<(), Error> {
    let rights = |bytes: &[u8]| -> Result<toml::Table, Error> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::Invalid(vec!["a platform's manifest is not UTF-8".into()]))?;
        let mut table: toml::Table = text
            .parse()
            .map_err(|e| Error::Invalid(vec![format!("a platform's manifest: {e}")]))?;
        table.remove("pack");
        Ok(table)
    };
    let Some((first, rest)) = configs.split_first() else {
        return Ok(());
    };
    let first = rights(first)?;
    for other in rest {
        let other = rights(other)?;
        let differs = first
            .keys()
            .chain(other.keys())
            .find(|k| first.get(*k) != other.get(*k));
        if let Some(field) = differs {
            return Err(Error::Invalid(vec![format!(
                "the can's platforms carry different manifests ({field} differs); every \
                 platform must declare the same rights"
            )]));
        }
    }
    Ok(())
}

// ---- merging ---------------------------------------------------------------------------------

/// The result of [`merge`].
#[derive(Debug)]
pub struct Merged {
    pub dir: PathBuf,
    /// `NAME:VERSION`.
    pub name: String,
    /// The platforms in the merged can, in index order.
    pub platforms: Vec<Platform>,
    /// Digest of the merged can's index.
    pub index_digest: String,
}

/// One platform's manifest in an input can.
struct Part<'a> {
    reader: &'a Reader,
    desc: Descriptor,
    bytes: Vec<u8>,
    manifest: ImageManifest,
}

impl Reader {
    /// The can index's descriptor in `index.json` and the can index itself.
    fn can_index(&self) -> Result<(Descriptor, ImageIndex), Error> {
        let index_path = self.dir.join("index.json");
        let top_bytes = std::fs::read(&index_path).map_err(|e| io_err(&index_path, e))?;
        let top: ImageIndex = Self::parse(&top_bytes, "index.json")?;
        let [entry] = top.manifests.as_slice() else {
            return Err(Error::Invalid(vec![
                "index.json must point at exactly one can".into(),
            ]));
        };
        if entry.media_type != INDEX_MEDIA_TYPE {
            return Err(Error::Invalid(vec![
                "expected a can index in index.json".into(),
            ]));
        }
        let index: ImageIndex = Self::parse(&self.read_doc(entry)?, "can index")?;
        if index.artifact_type.as_deref() != Some(ARTIFACT_TYPE) {
            return Err(Error::Invalid(vec!["not a can (artifactType)".into()]));
        }
        Ok((entry.clone(), index))
    }
}

/// Merges cans (`cant pack` layouts, or earlier merges) into one can at `out` whose index lists
/// every platform. Every input must be the same can: one name and version, and the same manifest
/// apart from `[pack]` ([`same_rights`]), so the label is the same on every platform. No platform may appear twice. The
/// output is deterministic: platforms sorted by OS and architecture, blobs stored once.
pub fn merge(inputs: &[PathBuf], out: &Path) -> Result<Merged, Error> {
    if inputs.is_empty() {
        return Err(Error::Invalid(vec!["nothing to merge".into()]));
    }
    let readers = inputs
        .iter()
        .map(|p| Reader::open(p))
        .collect::<Result<Vec<_>, _>>()?;
    let mut name: Option<String> = None;
    let mut parts: Vec<Part<'_>> = Vec::new();
    for (reader, path) in readers.iter().zip(inputs) {
        let (entry, index) = reader.can_index()?;
        let ref_name = entry
            .annotations
            .get(REF_ANNOTATION)
            .cloned()
            .ok_or_else(|| {
                Error::Invalid(vec![format!("{}: the can has no name", path.display())])
            })?;
        match &name {
            Some(n) if *n != ref_name => {
                return Err(Error::Invalid(vec![format!(
                    "{} is {ref_name}, not {n}: only builds of the same can merge",
                    path.display()
                )]));
            }
            _ => name = Some(ref_name),
        }
        for desc in index.manifests {
            if desc.media_type != MANIFEST_MEDIA_TYPE || desc.platform.is_none() {
                return Err(Error::Invalid(vec![format!(
                    "{}: a platform entry is not a platform manifest",
                    path.display()
                )]));
            }
            let bytes = reader.read_doc(&desc)?;
            let manifest: ImageManifest = Reader::parse(&bytes, "manifest")?;
            if manifest.artifact_type.as_deref() != Some(ARTIFACT_TYPE)
                || manifest.config.media_type != CONFIG_MEDIA_TYPE
                || !manifest
                    .annotations
                    .get(FORMAT_ANNOTATION)
                    .is_some_and(|f| FORMATS.contains(&f.as_str()))
            {
                return Err(Error::Invalid(vec![format!(
                    "{}: not a can manifest of a format this cant reads",
                    path.display()
                )]));
            }
            parts.push(Part {
                reader,
                desc,
                bytes,
                manifest,
            });
        }
    }
    let configs: Vec<String> = parts
        .iter()
        .map(|p| p.manifest.config.digest.clone())
        .collect();
    same_config(&configs, |i| {
        parts[i].reader.read_doc(&parts[i].manifest.config)
    })
    .map_err(|e| match e {
        Error::Invalid(v) => Error::Invalid(
            v.into_iter()
                .map(|m| {
                    m.replace(
                        "the can's platforms carry different manifests",
                        "the inputs' manifests differ",
                    ) + " (compare them with cant inspect)"
                })
                .collect(),
        ),
        other => other,
    })?;
    let platform_of = |p: &Part<'_>| p.desc.platform.clone().expect("checked above");
    parts.sort_by(|a, b| {
        let (pa, pb) = (platform_of(a), platform_of(b));
        (pa.os, pa.architecture).cmp(&(pb.os, pb.architecture))
    });
    if let Some(w) = parts
        .windows(2)
        .find(|w| platform_of(&w[0]) == platform_of(&w[1]))
    {
        let p = platform_of(&w[0]);
        return Err(Error::Invalid(vec![format!(
            "{}/{} appears twice",
            p.os, p.architecture
        )]));
    }

    let writer = Writer::create(out)?;
    let written = (|| {
        for part in &parts {
            for blob in std::iter::once(&part.manifest.config).chain(&part.manifest.layers) {
                let d = blob.parsed_digest()?;
                let copied = writer.put_file(&blob.media_type, &part.reader.blob_path(&d))?;
                if copied.digest != blob.digest || copied.size != blob.size {
                    return Err(Error::Invalid(vec![format!(
                        "blob {} doesn't match its descriptor",
                        blob.digest
                    )]));
                }
            }
            // The manifest's exact bytes, so its digest (and any signature over it) is kept.
            writer.put_bytes(MANIFEST_MEDIA_TYPE, &part.bytes)?;
        }
        let index = ImageIndex {
            schema_version: 2,
            media_type: INDEX_MEDIA_TYPE.into(),
            artifact_type: Some(ARTIFACT_TYPE.into()),
            manifests: parts.iter().map(|p| p.desc.clone()).collect(),
            annotations: BTreeMap::new(),
        };
        let mut index_desc = writer.put_json(INDEX_MEDIA_TYPE, &index)?;
        index_desc.artifact_type = Some(ARTIFACT_TYPE.into());
        let name = name.clone().expect("at least one input");
        index_desc.annotations.insert(REF_ANNOTATION.into(), name);
        let digest = index_desc.digest.clone();
        writer.finish(index_desc)?;
        Ok(digest)
    })();
    match written {
        Ok(index_digest) => Ok(Merged {
            dir: out.to_path_buf(),
            name: name.expect("at least one input"),
            platforms: parts.iter().map(platform_of).collect(),
            index_digest,
        }),
        Err(e) => {
            let _ = std::fs::remove_dir_all(out);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes xz can't shrink (xorshift output).
    fn noise(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn files_are_stored_compressed_only_when_that_pays() {
        let dir = tempfile::tempdir().expect("tempdir");
        let w = Writer::create(&dir.path().join("can")).expect("writer");
        assert!(
            Writer::create(&dir.path().join("can")).is_err(),
            "must not exist yet"
        );
        let random = dir.path().join("random");
        std::fs::write(&random, noise(64 * 1024)).expect("write");
        let (desc, d, size) = w.put_file_compressed(&random).expect("put");
        assert_eq!(desc.media_type, FILE_MEDIA_TYPE, "noise is kept as it is");
        assert_eq!((desc.size, size), (64 * 1024, 64 * 1024));
        assert_eq!(desc.digest, d.to_string());
        let text = dir.path().join("text");
        std::fs::write(&text, "the same line again\n".repeat(5000)).expect("write");
        let (desc, _, size) = w.put_file_compressed(&text).expect("put");
        assert_eq!(desc.media_type, FILE_XZ_MEDIA_TYPE);
        assert!(desc.size < size / 10, "{} of {size}", desc.size);
        // The same files again: the blobs are already there.
        assert_eq!(
            w.put_file_compressed(&random).expect("again").0,
            w.put_file_compressed(&random).expect("again").0
        );
        assert_eq!(
            w.put_file_compressed(&text).expect("again").0.media_type,
            FILE_XZ_MEDIA_TYPE
        );
        let bundle = w.put_bundle_compressed(&random).expect("bundle").0;
        assert_eq!(bundle.media_type, BUNDLE_MEDIA_TYPE);
        // A file that isn't there.
        assert!(w.put_file_compressed(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_layout_pointing_straight_at_a_manifest_reads_it_and_checks_its_blob() {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = dir.path().join("can");
        let w = Writer::create(&at).expect("writer");
        // A single-platform layout: index.json names the image manifest itself.
        let missing = Descriptor::new(MANIFEST_MEDIA_TYPE, Digest::of_bytes(b"{}"), 2);
        w.finish(missing).expect("finish");
        let err = Reader::open(&at).expect("open").can().expect_err("no blob");
        assert!(
            matches!(&err, Error::Io { path, .. } if path.starts_with(at.join("blobs"))),
            "{err:?}"
        );
        // Present but not a can manifest.
        let w = Writer::create(&dir.path().join("other")).expect("writer");
        let doc = w
            .put_bytes(MANIFEST_MEDIA_TYPE, b"{\"schemaVersion\": 2}")
            .expect("put");
        w.finish(doc).expect("finish");
        let err = Reader::open(&dir.path().join("other"))
            .expect("open")
            .can()
            .expect_err("not a manifest");
        assert!(matches!(err, Error::Invalid(_)), "{err:?}");
    }

    #[test]
    fn large_files_that_wont_compress_are_sampled_not_compressed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = |name: &str, bytes: Vec<u8>| {
            let p = dir.path().join(name);
            std::fs::write(&p, bytes).expect("write");
            p
        };
        let mb: u64 = 1 << 20;
        let random = at("random", noise(4 << 20));
        let text = at("text", "the same line again\n".repeat(220_000).into_bytes());
        let text_size = std::fs::metadata(&text).expect("size").len();
        assert!(text_size > 4 * mb);
        // Over the threshold: noise is caught by its samples, text isn't.
        assert!(incompressible(&random, 4 * mb, 3 * mb).expect("sample"));
        assert!(!incompressible(&text, text_size, 3 * mb).expect("sample"));
        // At or under the threshold, or too small for eight slices: the full pass decides.
        assert!(!incompressible(&random, 4 * mb, 4 * mb).expect("at"));
        assert!(!incompressible(&random, 2 * mb - 1, 0).expect("tiny"));
        // Like a GGUF model: a header of text (bigger than any one slice), then weights. The
        // header doesn't decide: the first slice is in the middle of the first eighth.
        let mut model = "token\n".repeat(200_000).into_bytes();
        model.extend(noise(30 << 20));
        let model_size = model.len() as u64;
        let model = at("model", model);
        assert!(incompressible(&model, model_size, 3 * mb).expect("model"));
        // Like a program: compressible all through, with some noise in it.
        let mut program = "mov rax, rbx\n".repeat(400_000).into_bytes();
        program[(2 << 20)..(3 << 20)].copy_from_slice(&noise(1 << 20));
        let program_size = program.len() as u64;
        let program = at("program", program);
        assert!(!incompressible(&program, program_size, 3 * mb).expect("program"));
        // A file shorter than it claims (changed while packing) is an error, not a guess.
        assert!(incompressible(&random, 9 * mb, 3 * mb).is_err());
        assert!(incompressible(&dir.path().join("missing"), 9 * mb, 3 * mb).is_err());

        // Through the writer, at the real threshold: stored as it is, without a full pass.
        let w = Writer::create(&dir.path().join("can")).expect("writer");
        let big = at("big", noise(SAMPLE_ABOVE as usize + 1));
        let (desc, d, size) = w.put_file_compressed(&big).expect("put");
        assert_eq!(desc.media_type, FILE_MEDIA_TYPE);
        assert_eq!(
            (size, desc.digest.clone()),
            (SAMPLE_ABOVE + 1, d.to_string())
        );
        assert_eq!(
            w.put_bundle_compressed(&big).expect("bundle").0.media_type,
            BUNDLE_MEDIA_TYPE
        );
    }

    #[test]
    fn architectures_have_their_oci_names() {
        assert_eq!(oci_arch("x86_64"), "amd64");
        assert_eq!(oci_arch("aarch64"), "arm64");
        assert_eq!(oci_arch("riscv64"), "riscv64");
    }

    #[test]
    fn operating_systems_have_their_oci_names() {
        assert_eq!(oci_os("macos"), "darwin");
        assert_eq!(oci_os("linux"), "linux");
        let here = this_platform();
        assert_ne!(here.os, "macos", "OCI names macOS darwin");
    }

    #[test]
    fn a_blob_that_does_not_match_its_name_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let w = Writer::create(&dir.path().join("can")).expect("writer");
        let source = dir.path().join("f");
        std::fs::write(&source, b"real").expect("write");
        // A blob already under that digest, with other bytes in it.
        std::fs::write(w.blob_path(&Digest::of_bytes(b"real")), b"fake").expect("plant");
        let e = w.put_file(FILE_MEDIA_TYPE, &source).expect_err("mismatch");
        assert!(e.to_string().contains("changed while being packed"), "{e}");
    }
}
