//! The `binary` preset (docs/reference/canfile.md §5): a native executable from a release archive.

use std::collections::BTreeMap;
use std::path::Path;

use cant_registry::fetch::Expect;

use super::archive::{self, Kind};
use super::canfile::{Lock, Pinned, Recipe, is_darwin};
use super::make::{Env, Staged, check_listed, check_program, is_license_name};

/// Resolves the sources of every platform the Canfile builds and pins them.
pub fn lock(r: &Recipe, env: &Env) -> Result<Lock, String> {
    let mut source = BTreeMap::new();
    for a in r.targets() {
        let url = r.url_for(&a).expect("listed");
        let got = env.fetch(&url, &Expect::Anything)?;
        if let Some(sums_url) = r.checksums_for(&a) {
            let sums = env.fetch(&sums_url, &Expect::Anything)?;
            let text =
                std::fs::read_to_string(&sums.path).map_err(|e| format!("{sums_url}: {e}"))?;
            check_listed(&text, &url, &got.sha256).map_err(|e| format!("{sums_url}: {e}"))?;
        }
        source.insert(
            a,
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

/// Whether a member of lock key `key`'s archive is its program or under one of its `include`
/// paths: what the build unpacks besides license files, and what `--lock` reads libraries for.
pub fn from_source(r: &Recipe, key: &str, p: &str) -> bool {
    p == r.run_in_source(key)
        || r.include_for(key)
            .iter()
            .any(|i| p == i || p.starts_with(&format!("{i}/")))
}

/// The error for a source without its program: names the field that says where it is.
pub fn no_program(r: &Recipe, key: &str) -> String {
    let run = r.run_in_source(key);
    let field = if is_darwin(key) && run != r.canfile.build.run {
        "build.darwin.run"
    } else {
        "build.run"
    };
    format!("the source has no `{run}` ({field})")
}

/// The field that says whether lock key `key`'s archive has its top directory left out.
pub fn strip_field(r: &Recipe, key: &str) -> &'static str {
    if is_darwin(key)
        && r.canfile
            .build
            .darwin
            .as_ref()
            .is_some_and(|d| d.strip_top_dir.is_some())
    {
        "build.darwin.strip_top_dir"
    } else {
        "build.strip_top_dir"
    }
}

/// Stages lock key `arch`'s build under `staged.app`. A darwin program found elsewhere in its
/// archive (`[build.darwin] run`) is moved to `build.run`, the path every platform's label names.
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
    let run = r.run_in_source(arch);
    let include = r.include_for(arch);
    match archive::kind(&pinned.url) {
        kind @ (Kind::Tar(_) | Kind::Zip) => {
            let run_dir = Path::new(run)
                .parent()
                .map(|p| p.to_string_lossy().into_owned());
            let strip = r.strip_top_dir_for(arch);
            let field = strip_field(r, arch);
            let u = archive::unpack_stripped(&got.path, kind, strip, field, &staged.app, |p| {
                from_source(r, arch, p)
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
    let found = staged.app.join(run);
    if !found.is_file() {
        return Err(no_program(r, arch));
    }
    let program = staged.app.join(&r.canfile.build.run);
    if found != program {
        if program.exists() {
            return Err(format!(
                "`{}` (build.run) is in the darwin archive too, beside its program `{run}`",
                r.canfile.build.run
            ));
        }
        if let Some(parent) = program.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::rename(&found, &program).map_err(|e| format!("{}: {e}", program.display()))?;
    }
    check_program(&program, arch)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Errors name the field that says whether a platform's archive has its top directory left
    /// out: darwin's own when it sets one.
    #[test]
    fn the_strip_field_is_darwins_when_it_sets_one() {
        let canfile = |darwin: &str| {
            format!(
                "canfile_version = 0\nname = \"t\"\nversion = \"1.0\"\ndescription = \"t\"\n\n\
                 [build]\nruntime = \"binary\"\nurl = \"https://x.test/t_{{arch}}.tar.gz\"\n\
                 arch = {{ amd64 = \"amd64\", arm64 = \"arm64\" }}\nrun = \"bin/t\"\n\
                 strip_top_dir = true\n\n[build.darwin]\nurl = \"https://x.test/t_mac.zip\"\n\
                 {darwin}\n[capabilities]\nnetwork = false\n"
            )
        };
        let opts = crate::canfile::Options::default();
        let own = crate::canfile::parse(&canfile("strip_top_dir = false\n"), opts).expect("parse");
        assert_eq!(
            strip_field(&own, crate::canfile::DARWIN),
            "build.darwin.strip_top_dir"
        );
        assert!(!own.strip_top_dir_for(crate::canfile::DARWIN));
        assert_eq!(strip_field(&own, "amd64"), "build.strip_top_dir");
        let inherited = crate::canfile::parse(&canfile(""), opts).expect("parse");
        assert_eq!(
            strip_field(&inherited, crate::canfile::DARWIN),
            "build.strip_top_dir"
        );
        assert!(inherited.strip_top_dir_for(crate::canfile::DARWIN));
    }
}
