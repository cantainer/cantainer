//! The `binary` preset (docs/CANFILE.md §5): a native executable from a release archive.

use std::collections::BTreeMap;
use std::path::Path;

use cant_registry::fetch::Expect;

use super::archive::{self, Kind};
use super::canfile::{Lock, Pinned, Recipe};
use super::make::{Env, Staged, check_elf, is_license_name};

/// Resolves the sources of every architecture the Canfile builds and pins them.
pub fn lock(
    r: &Recipe,
    arch: &BTreeMap<String, String>,
    checksums: Option<&str>,
    env: &Env,
) -> Result<Lock, String> {
    let version = &r.canfile.version;
    let mut source = BTreeMap::new();
    for a in arch.keys() {
        let url = r.source.url_for(version, a).expect("listed");
        let got = env.fetch(&url, &Expect::Anything)?;
        if let Some(c) = checksums {
            let sums_url = c.replace("{version}", version).replace("{arch}", &arch[a]);
            let sums = env.fetch(&sums_url, &Expect::Anything)?;
            let text =
                std::fs::read_to_string(&sums.path).map_err(|e| format!("{sums_url}: {e}"))?;
            check_listed(&text, &url, &got.sha256).map_err(|e| format!("{sums_url}: {e}"))?;
        }
        source.insert(
            a.clone(),
            Pinned {
                url,
                sha256: got.sha256,
            },
        );
    }
    Ok(Lock {
        source,
        ..Lock::default()
    })
}

/// Checks that `url`'s file is listed in a `sha256sum`-style checksum file with `sha256`.
fn check_listed(sums: &str, url: &str, sha256: &str) -> Result<(), String> {
    let file = url.rsplit('/').next().unwrap_or(url);
    let listed = sums.lines().find_map(|l| {
        let mut parts = l.split_whitespace();
        let (hash, name) = (parts.next()?, parts.next()?);
        (name.trim_start_matches('*') == file).then(|| hash.to_ascii_lowercase())
    });
    match listed {
        Some(h) if h == sha256 => Ok(()),
        Some(h) => Err(format!(
            "upstream lists {file} with SHA-256 {h}, but the download is {sha256}"
        )),
        None => Err(format!("{file} isn't listed")),
    }
}

/// Stages this architecture's build under `staged.app`.
pub fn stage(
    r: &Recipe,
    lock: &Lock,
    arch: &str,
    env: &Env,
    staged: &Staged,
) -> Result<(), String> {
    let pinned = lock.source.get(arch).ok_or_else(|| {
        format!(
            "{} isn't built for {arch} (build.arch lists {})",
            r.canfile.name,
            lock.source.keys().cloned().collect::<Vec<_>>().join(", ")
        )
    })?;
    let got = env.fetch(&pinned.url, &Expect::Sha256(pinned.sha256.clone()))?;
    let run = &r.canfile.build.run;
    let include = &r.canfile.build.include;
    match archive::kind(&pinned.url) {
        Kind::TarGz => {
            let run_dir = Path::new(run)
                .parent()
                .map(|p| p.to_string_lossy().into_owned());
            let u = archive::unpack_tar_gz(&got.path, &staged.app, |p| {
                p == run
                    || include
                        .iter()
                        .any(|i| p == i || p.starts_with(&format!("{i}/")))
                    || (is_license_name(p) && {
                        let dir = Path::new(p)
                            .parent()
                            .map(|d| d.to_string_lossy().into_owned());
                        dir.as_deref().unwrap_or("").is_empty() || dir == run_dir
                    })
            })?;
            staged.notes.borrow_mut().extend(u.notes);
        }
        Kind::Plain => {
            if !include.is_empty() {
                return Err("build.include needs an archive source".into());
            }
            archive::place_plain(&got.path, &staged.app.join(run))?;
        }
    }
    let program = staged.app.join(run);
    if !program.is_file() {
        return Err(format!("the source has no `{run}` (build.run)"));
    }
    check_elf(&program, arch)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_files_are_read_like_sha256sum() {
        let sums = "abc123  tool_Linux_x86_64.tar.gz\nDEF456 *tool_Linux_arm64.tar.gz\n";
        let url = "https://x/v1/tool_Linux_arm64.tar.gz";
        assert!(check_listed(sums, url, "def456").is_ok());
        assert!(
            check_listed(sums, url, "000")
                .expect_err("refused")
                .contains("upstream lists")
        );
        assert!(
            check_listed(sums, "https://x/other.tar.gz", "abc123")
                .expect_err("refused")
                .contains("isn't listed")
        );
    }
}
