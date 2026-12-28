//! Which wheels a can may use, and what license a wheel's metadata names: the python preset's
//! rules, shared with `cant import` (design/CAN-IMPORT.md, 15.5) so the importer never calls a
//! wheel usable that the builder's pip would refuse. No I/O.
//!
//! The builder runs pip with `--python-version`, `--implementation cp`, `--abi cpXY`,
//! `--abi abi3`, `--abi none`, `--only-binary=:all:` and the [`platforms`] of each target; the
//! tags pip then accepts (its `packaging.tags`) are [`supported`].

use std::collections::BTreeSet;

use serde_json::Value;

use crate::canfile::{is_darwin, python_minor};

/// The oldest macOS a darwin can's wheels may need: the oldest `cant` runs on.
pub const MACOS_MAJOR: u32 = 14;

/// The newest glibc a Linux can's wheels may need: the Debian base's (trixie, 2.41).
pub const GLIBC_MINOR: u32 = 41;

/// The machine name in manylinux wheel tags for lock key `arch`.
pub fn machine(arch: &str) -> Result<&'static str, String> {
    match arch {
        "amd64" => Ok("x86_64"),
        "arm64" => Ok("aarch64"),
        other => Err(format!("no wheels for {other}")),
    }
}

/// The `--platform` values the builder gives pip for lock key `arch` (`amd64`, `arm64`,
/// `darwin/arm64`).
pub fn platforms(arch: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    if is_darwin(arch) {
        for major in 11..=MACOS_MAJOR {
            for m in ["arm64", "universal2"] {
                out.push(format!("macosx_{major}_0_{m}"));
            }
        }
    } else {
        let m = machine(arch)?;
        for tag in ["manylinux1", "manylinux2010", "manylinux2014"] {
            out.push(format!("{tag}_{m}"));
        }
        for minor in 5..=GLIBC_MINOR {
            out.push(format!("manylinux_2_{minor}_{m}"));
        }
    }
    Ok(out)
}

/// The platform tags pip accepts for those `--platform` values: each as given, and on macOS
/// also what pip expands them to (macOS 10.4 to 10.16 `universal2` builds run on Apple silicon).
fn platform_tags(arch: &str) -> Result<BTreeSet<String>, String> {
    let mut out: BTreeSet<String> = platforms(arch)?.into_iter().collect();
    if is_darwin(arch) {
        for minor in 4..=16 {
            out.insert(format!("macosx_10_{minor}_universal2"));
        }
    }
    Ok(out)
}

/// Every `python-abi-platform` tag pip accepts for lock key `arch` and CPython `version`
/// (`3.12.16`), in no order: `packaging.tags`' `cpython_tags` and `compatible_tags` for the
/// builder's options.
pub fn supported(arch: &str, version: &str) -> Result<BTreeSet<String>, String> {
    let minor: u32 = python_minor(version)
        .strip_prefix("3.")
        .and_then(|m| m.parse().ok())
        .ok_or_else(|| format!("CPython {version}: not a 3.X version"))?;
    let plats = platform_tags(arch)?;
    let mut out = BTreeSet::new();
    let cp = format!("cp3{minor}");
    for p in &plats {
        for abi in [cp.as_str(), "abi3", "none"] {
            out.insert(format!("{cp}-{abi}-{p}"));
        }
        // abi3 wheels built for an older CPython 3.
        for older in 2..minor {
            out.insert(format!("cp3{older}-abi3-{p}"));
        }
    }
    // Pure-Python and interpreter-neutral wheels: py3X down to py30, and py3.
    let mut py: Vec<String> = (0..=minor).map(|m| format!("py3{m}")).collect();
    py.push("py3".into());
    for p in plats.iter().map(String::as_str).chain(["any"]) {
        for v in &py {
            out.insert(format!("{v}-none-{p}"));
        }
    }
    out.insert(format!("{cp}-none-any"));
    Ok(out)
}

/// A wheel file name's tags, each set expanded (`py2.py3`): `(pythons, abis, platforms)`.
/// `None` for a name that isn't a wheel's
/// (`{name}-{version}(-{build})?-{python}-{abi}-{platform}.whl`).
pub fn tags(filename: &str) -> Option<(Vec<String>, Vec<String>, Vec<String>)> {
    let stem = filename.strip_suffix(".whl")?;
    let parts: Vec<&str> = stem.split('-').collect();
    if !(5..=6).contains(&parts.len()) || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let n = parts.len();
    let split = |s: &str| s.split('.').map(str::to_owned).collect::<Vec<_>>();
    Some((
        split(parts[n - 3]),
        split(parts[n - 2]),
        split(parts[n - 1]),
    ))
}

/// Whether pip, run as the builder runs it, would take this wheel for lock key `arch` and
/// CPython `version`.
pub fn fits(filename: &str, arch: &str, version: &str) -> bool {
    let (Some((py, abi, plat)), Ok(ok)) = (tags(filename), supported(arch, version)) else {
        return false;
    };
    py.iter().any(|p| {
        abi.iter()
            .any(|a| plat.iter().any(|t| ok.contains(&format!("{p}-{a}-{t}"))))
    })
}

/// Whether a wheel is pure Python (`-none-any`): its files are its source.
pub fn is_pure(filename: &str) -> bool {
    tags(filename).is_some_and(|(_, abi, plat)| {
        abi.iter().any(|a| a == "none") && plat.iter().any(|p| p == "any")
    })
}

/// A package's license as an SPDX expression, if its metadata gives one: `License-Expression`,
/// a `License` field that is a single SPDX-like identifier (`MIT`, `Apache-2.0`), or else its
/// one OSI trove classifier when that names exactly one license ([`classifier_license`]).
/// `meta` is core metadata as JSON (PEP 566: `license_expression`, `license`, `classifier`).
pub fn license(meta: &Value) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    const DARWIN: &str = crate::canfile::DARWIN;

    #[test]
    fn platforms_are_the_bases_glibc_and_macos_11_to_14() {
        let linux = platforms("amd64").expect("amd64");
        assert!(linux.contains(&"manylinux2014_x86_64".into()));
        assert!(linux.contains(&"manylinux_2_41_x86_64".into()));
        assert!(!linux.contains(&"manylinux_2_42_x86_64".into()));
        assert!(platforms("arm64").expect("arm64")[0].ends_with("_aarch64"));
        let mac = platforms(DARWIN).expect("darwin");
        assert_eq!(mac.first().map(String::as_str), Some("macosx_11_0_arm64"));
        assert_eq!(
            mac.last().map(String::as_str),
            Some("macosx_14_0_universal2")
        );
        assert!(platforms("riscv64").is_err());
        assert!(supported("amd64", "2.7.18").is_err());
        assert!(supported("riscv64", "3.12.16").is_err());
    }

    #[test]
    fn wheels_fit_as_pip_takes_them() {
        for (wheel, arch, py, fits_it) in [
            // Pure Python, any target and version.
            ("yamllint-1.38.0-py3-none-any.whl", "amd64", "3.13.18", true),
            ("six-1.17.0-py2.py3-none-any.whl", DARWIN, "3.12.16", true),
            ("old-1.0-py2-none-any.whl", "amd64", "3.12.16", false),
            ("x-1.0-py312-none-any.whl", "amd64", "3.13.18", true),
            ("x-1.0-py314-none-any.whl", "amd64", "3.13.18", false),
            ("x-1.0-cp313-none-any.whl", "amd64", "3.13.18", true),
            // CPython's own ABI: exactly this minor version.
            (
                "pyyaml-6.0.3-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
                "amd64",
                "3.13.18",
                true,
            ),
            (
                "pyyaml-6.0.3-cp313-cp313-manylinux_2_17_x86_64.whl",
                "amd64",
                "3.12.16",
                false,
            ),
            (
                "pyyaml-6.0.3-cp313-cp313-manylinux_2_17_x86_64.whl",
                "arm64",
                "3.13.18",
                false,
            ),
            // abi3: built for this or an older CPython 3.
            (
                "cryptography-46.0.0-cp311-abi3-manylinux_2_34_aarch64.whl",
                "arm64",
                "3.13.18",
                true,
            ),
            (
                "x-1.0-cp314-abi3-manylinux_2_34_aarch64.whl",
                "arm64",
                "3.13.18",
                false,
            ),
            // Newer than the base's glibc; plain linux tags.
            (
                "x-1.0-cp313-cp313-manylinux_2_42_x86_64.whl",
                "amd64",
                "3.13.18",
                false,
            ),
            (
                "x-1.0-cp313-cp313-linux_x86_64.whl",
                "amd64",
                "3.13.18",
                false,
            ),
            (
                "x-1.0-cp313-cp313-musllinux_1_2_x86_64.whl",
                "amd64",
                "3.13.18",
                false,
            ),
            // macOS: 11 to 14 arm64 or universal2, and 10.x universal2.
            (
                "x-1.0-cp313-cp313-macosx_11_0_arm64.whl",
                DARWIN,
                "3.13.18",
                true,
            ),
            (
                "x-1.0-cp313-cp313-macosx_15_0_arm64.whl",
                DARWIN,
                "3.13.18",
                false,
            ),
            (
                "x-1.0-cp313-cp313-macosx_10_9_universal2.whl",
                DARWIN,
                "3.13.18",
                true,
            ),
            (
                "x-1.0-cp313-cp313-macosx_10_9_x86_64.whl",
                DARWIN,
                "3.13.18",
                false,
            ),
            (
                "x-1.0-cp313-cp313-macosx_11_0_arm64.whl",
                "arm64",
                "3.13.18",
                false,
            ),
            // A build tag; names that aren't a wheel's.
            ("x-1.0-1-py3-none-any.whl", "amd64", "3.13.18", true),
            ("x-1.0.tar.gz", "amd64", "3.13.18", false),
            ("x-py3-none-any.whl", "amd64", "3.13.18", false),
            ("x-1.0--none-any.whl", "amd64", "3.13.18", false),
            ("x-1.0-py3-none-any.whl", "riscv64", "3.13.18", false),
        ] {
            assert_eq!(fits(wheel, arch, py), fits_it, "{wheel} {arch} {py}");
        }
        assert!(is_pure("x-1.0-py2.py3-none-any.whl"));
        assert!(!is_pure("x-1.0-cp313-cp313-macosx_11_0_arm64.whl"));
        assert!(!is_pure("x.tar.gz"));
    }

    #[test]
    fn the_flags_the_builder_gives_pip_are_these_platforms() {
        // python.rs builds pip's `--platform` list from `platforms`: the same tags.
        let tags = supported("amd64", "3.12.16").expect("tags");
        for p in platforms("amd64").expect("amd64") {
            assert!(tags.contains(&format!("cp312-cp312-{p}")), "{p}");
        }
    }

    #[test]
    fn licenses_come_from_the_expression_the_field_or_one_classifier() {
        assert_eq!(
            license(
                &serde_json::json!({"license_expression": "GPL-3.0-or-later", "license": "MIT"})
            )
            .as_deref(),
            Some("GPL-3.0-or-later")
        );
        assert_eq!(
            license(&serde_json::json!({"license": "Apache-2.0"})).as_deref(),
            Some("Apache-2.0")
        );
        assert_eq!(
            license(&serde_json::json!({"license": "The MIT License, see LICENSE"})),
            None
        );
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
}
