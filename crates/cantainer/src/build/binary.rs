//! The `binary` preset (docs/reference/canfile.md §5): a native executable from a release archive.

use std::collections::BTreeMap;
use std::path::Path;

use cant_registry::fetch::Expect;

use super::archive::{self, Kind};
use super::canfile::{Lock, Pinned, Recipe};
use super::make::{Env, Staged, check_elf, check_listed, is_license_name};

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

/// Whether an archive member is `build.run` or under a `build.include` path: what the build
/// unpacks besides license files, and what `--lock` reads libraries for.
pub fn from_source(r: &Recipe, p: &str) -> bool {
    p == r.canfile.build.run
        || r.canfile
            .build
            .include
            .iter()
            .any(|i| p == i || p.starts_with(&format!("{i}/")))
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
        kind @ (Kind::Tar(_) | Kind::Zip) => {
            let run_dir = Path::new(run)
                .parent()
                .map(|p| p.to_string_lossy().into_owned());
            let u = archive::unpack(&got.path, kind, None, &staged.app, |p| {
                from_source(r, p)
                    || (is_license_name(p) && {
                        let dir = Path::new(p)
                            .parent()
                            .map(|d| d.to_string_lossy().into_owned());
                        dir.as_deref().unwrap_or("").is_empty() || dir == run_dir
                    })
            })?;
            staged.notes.borrow_mut().extend(u.notes);
        }
        Kind::Plain | Kind::Compressed(_) => {
            if !include.is_empty() {
                return Err("build.include needs an archive source".into());
            }
            match archive::kind(&pinned.url) {
                Kind::Compressed(c) => {
                    archive::place_compressed(&got.path, c, &staged.app.join(run))?;
                }
                _ => archive::place_plain(&got.path, &staged.app.join(run))?,
            }
        }
    }
    let program = staged.app.join(run);
    if !program.is_file() {
        return Err(format!("the source has no `{run}` (build.run)"));
    }
    check_elf(&program, arch)?;
    Ok(())
}
