//! Golden plans (design/CAN-IMPORT.md §5): each `testdata/plans/<case>/` holds a request
//! (`ref.txt`), a descriptor (`descriptor.json`), targets (`targets.txt`) and, if it has one,
//! an overrides file (`overrides.toml`); the plan's JSON
//! and draft Canfile must match `plan.json` and `Canfile` (absent when there is no draft) byte
//! for byte. `CANT_IMPORT_BLESS=1 cargo test -p cant-import --test plans` rewrites them, and
//! refuses to change an existing golden unless `RULESET_VERSION` moved past the version in
//! `testdata/plans/RULESET`.

use std::path::Path;

use cant_import::plan::{Overrides, RULESET_VERSION, Ruleset, RuntimeTable, TargetSet};
use cant_import::{PackageDescriptor, PackageRef, plan_import};

const GENERATOR: &str = concat!("\"cant-import ", env!("CARGO_PKG_VERSION"), "\"");

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The plan for one case: its JSON (the generator's version written as VERSION, so a release
/// doesn't change the goldens) and its draft.
fn run(case: &Path, runtimes: &RuntimeTable) -> (String, Option<String>) {
    let request = PackageRef::parse(read(&case.join("ref.txt")).trim()).expect("ref.txt");
    let bytes = std::fs::read(case.join("descriptor.json")).expect("descriptor.json");
    let d = PackageDescriptor::from_json(&bytes)
        .unwrap_or_else(|e| panic!("{}: {e:?}", case.display()));
    let targets = TargetSet::parse(&read(&case.join("targets.txt"))).expect("targets.txt");
    let overrides = match std::fs::read_to_string(case.join("overrides.toml")) {
        Ok(text) => Overrides::parse(&text).expect("overrides.toml"),
        Err(_) => Overrides::none(),
    };
    let plan = plan_import(
        &request,
        &d,
        &Ruleset::CURRENT,
        &overrides,
        &targets,
        runtimes,
    )
    .unwrap_or_else(|e| panic!("{}: {e:?}", case.display()));
    let json = plan.to_json().replace(GENERATOR, "\"cant-import VERSION\"");
    (json, plan.canfile)
}

#[test]
fn plans_match_their_goldens() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/plans");
    let bless = std::env::var_os("CANT_IMPORT_BLESS").is_some();
    let runtimes = RuntimeTable::parse(&read(&root.join("runtimes.toml"))).expect("runtimes");
    let recorded: u32 = read(&root.join("RULESET")).trim().parse().expect("RULESET");
    let mut cases: Vec<_> = std::fs::read_dir(&root)
        .expect("plans")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.is_dir())
        .collect();
    cases.sort();
    assert!(cases.len() >= 10, "{} cases", cases.len());

    let mut differ = Vec::new();
    let mut changed_existing = false;
    let mut writes = Vec::new();
    for case in &cases {
        let (json, canfile) = run(case, &runtimes);
        // The same inputs again give the same bytes.
        assert_eq!(run(case, &runtimes), (json.clone(), canfile.clone()));
        for (file, want) in [("plan.json", Some(json)), ("Canfile", canfile)] {
            let path = case.join(file);
            let have = std::fs::read_to_string(&path).ok();
            if have == want {
                continue;
            }
            differ.push(path.display().to_string());
            changed_existing |= have.is_some();
            writes.push((path, want));
        }
    }
    if bless {
        // Checked before anything is written, so a refused bless leaves the goldens as they
        // were.
        assert!(
            !changed_existing || recorded < RULESET_VERSION,
            "goldens changed with RULESET_VERSION still {RULESET_VERSION}: bump it \
             (plan.rs) when the rules change what a plan says: {differ:?}"
        );
        for (path, want) in writes {
            match want {
                Some(text) => std::fs::write(&path, text).expect("write"),
                None => std::fs::remove_file(&path).expect("remove"),
            }
        }
        std::fs::write(root.join("RULESET"), format!("{RULESET_VERSION}\n")).expect("RULESET");
    } else {
        assert_eq!(
            recorded, RULESET_VERSION,
            "testdata/plans/RULESET: bless the goldens"
        );
        assert!(
            differ.is_empty(),
            "plans differ from their goldens (CANT_IMPORT_BLESS=1 to rewrite): {differ:?}"
        );
    }
}
