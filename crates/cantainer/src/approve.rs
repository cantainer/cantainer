//! Approval on first run (CANS.md §5): a can from a registry runs only once its user approved
//! what it asks for. The approval is kept per repository and signer in
//! `$XDG_CONFIG_HOME/cantainer/approvals/` (a protected path: no cant can write it), with the
//! rights approved and the digests accepted so far. An update with no new rights runs; one
//! that asks for more shows only the difference and asks again; another signer asks again in
//! full, with a warning. The question goes to the terminal (`/dev/tty`), never to stdin, which
//! belongs to the program (an MCP server's protocol stream).

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};

use cant_policy::Rights;
use cant_registry::Reference;
use cant_registry::signed::Record;
use serde::{Deserialize, Serialize};

/// What the user approved for one repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// The signer the cans were signed by (`None`: unsigned, accepted by the trust policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// The signer's OIDC issuer, for keyless signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// When the newest approved signature was logged (seconds since the epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged: Option<i64>,
    /// When it was approved (seconds since the epoch), and how: `prompt` or `cant approve`.
    pub approved_at: i64,
    pub how: String,
    /// The index digests accepted so far.
    pub digests: BTreeSet<String>,
    /// The rights approved: those of the newest approved can.
    pub rights: Rights,
}

/// What a run needs, given the stored approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// This digest was approved.
    Run,
    /// A new digest from the same signer that asks for nothing new: record it and run.
    Updated,
    /// Ask. `added`: only these rights are new (`None`: ask about all of them).
    /// `previous`: the signer the approval was for, when it was another one.
    Ask {
        added: Option<Rights>,
        previous: Option<String>,
    },
    /// Older than the newest approved signature: refused unless the user allows a downgrade.
    Downgrade { approved: i64, this: i64 },
}

/// Where the approval for `reference`'s repository lives under `config`
/// (`$XDG_CONFIG_HOME`): `cantainer/approvals/<registry>/<repository>.toml`.
pub fn path(config: &Path, reference: &Reference) -> Result<PathBuf, String> {
    let rel = PathBuf::from(reference.resolve_registry()).join(reference.repository());
    // The parser allows neither, but this decides where a file is written.
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!("`{reference}` can't name an approval file"));
    }
    let mut file = config.join("cantainer/approvals").join(rel);
    file.as_mut_os_string().push(".toml");
    Ok(file)
}

/// The approval in `file`, if there is one.
pub fn load(file: &Path) -> Result<Option<Approval>, String> {
    match std::fs::read_to_string(file) {
        Ok(text) => toml::from_str(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("can't read {}: {e}", file.display())),
    }
}

/// Writes `approval` to `file` (replacing it whole, never half-written).
pub fn save(file: &Path, approval: &Approval) -> Result<(), String> {
    let fail = |e: &dyn std::fmt::Display| format!("can't write {}: {e}", file.display());
    let text = toml::to_string(approval).map_err(|e| fail(&e))?;
    let dir = file.parent().ok_or_else(|| fail(&"no parent directory"))?;
    std::fs::create_dir_all(dir).map_err(|e| fail(&e))?;
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, text).map_err(|e| fail(&e))?;
    std::fs::rename(&tmp, file).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(&e)
    })?;
    Ok(())
}

/// Deletes the approval in `file`; `false` if there was none.
pub fn revoke(file: &Path) -> Result<bool, String> {
    match std::fs::remove_file(file) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("can't remove {}: {e}", file.display())),
    }
}

/// What running the can `record` describes, asking for `rights`, needs.
pub fn decide(stored: Option<&Approval>, record: &Record, rights: &Rights) -> Decision {
    let Some(a) = stored else {
        return Decision::Ask {
            added: None,
            previous: None,
        };
    };
    if a.signer != record.signer || a.issuer != record.issuer {
        return Decision::Ask {
            added: None,
            previous: Some(signer_text(&a.signer, &a.issuer)),
        };
    }
    if a.digests.contains(&record.index) {
        return Decision::Run;
    }
    if let (Some(approved), Some(this)) = (a.logged, record.logged)
        && this < approved
    {
        return Decision::Downgrade { approved, this };
    }
    let added = rights.added_to(&a.rights);
    if added.is_empty() {
        Decision::Updated
    } else {
        Decision::Ask {
            added: Some(added),
            previous: None,
        }
    }
}

/// The approval after accepting the can `record` describes: the same signer keeps its
/// digests, another one starts over.
pub fn accept(
    stored: Option<Approval>,
    record: &Record,
    rights: &Rights,
    how: &str,
    now: i64,
) -> Approval {
    let same = stored
        .as_ref()
        .is_some_and(|a| a.signer == record.signer && a.issuer == record.issuer);
    let (mut digests, logged) = match stored {
        Some(a) if same => (a.digests, a.logged.max(record.logged)),
        _ => (BTreeSet::new(), record.logged),
    };
    digests.insert(record.index.clone());
    Approval {
        signer: record.signer.clone(),
        issuer: record.issuer.clone(),
        logged,
        approved_at: now,
        how: how.to_string(),
        digests,
        rights: rights.clone(),
    }
}

/// "signed by IDENTITY (ISSUER)", or "unsigned".
pub fn signer_text(signer: &Option<String>, issuer: &Option<String>) -> String {
    match (signer, issuer) {
        (Some(s), Some(i)) => format!("signed by {s} ({i})"),
        (Some(s), None) => format!("signed by {s}"),
        (None, _) => "unsigned".into(),
    }
}

/// What the user is asked about: the can (`title`: name, version, reference), its signer, and
/// all its rights or only the new ones.
pub fn question(title: &str, record: &Record, rights: &Rights, decision: &Decision) -> String {
    let mut out = String::new();
    let signer = signer_text(&record.signer, &record.issuer);
    if let Decision::Ask {
        previous: Some(p), ..
    } = decision
    {
        out.push_str(&format!(
            "warning: you approved this repository's cans as {p}; this one is {signer}\n"
        ));
    }
    out.push_str(&format!("{title}\n{signer}\n"));
    let lines = match decision {
        Decision::Ask {
            added: Some(added), ..
        } => {
            out.push_str("now also wants:\n");
            added.added_lines()
        }
        _ => {
            out.push_str("wants:\n");
            rights.lines()
        }
    };
    for l in lines {
        out.push_str(&format!("  {l}\n"));
    }
    out
}

/// Asks `question` on a terminal (`input`, `output`); only `y` or `yes` approves.
pub fn ask(input: &mut impl BufRead, output: &mut impl Write, question: &str) -> bool {
    if write!(output, "{question}Allow? [y/N] ").is_err() || output.flush().is_err() {
        return false;
    }
    let mut answer = String::new();
    if input.read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Asks on this process's controlling terminal; `None` if there is none.
pub fn ask_terminal(question: &str) -> Option<bool> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    let mut output = tty.try_clone().ok()?;
    Some(ask(
        &mut std::io::BufReader::new(tty),
        &mut output,
        question,
    ))
}

/// Now, in seconds since the epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `--approve-if-within POLICY.toml`: the envelope an operator allows (CANS.md §5). A can whose
/// rights fall within it runs without asking; nothing is stored, so each run checks again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Within {
    allow: Allow,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Allow {
    #[serde(default)]
    fs_ro: Vec<String>,
    #[serde(default)]
    fs_rw: Vec<String>,
    #[serde(default)]
    exec: Vec<String>,
    #[serde(default)]
    cants: Vec<String>,
    /// `"none"`, `"any"`, or a list of `host[:port]` entries.
    #[serde(default)]
    network: NetworkAllow,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    unix_sockets: bool,
    #[serde(default)]
    chmod_by_path: bool,
    /// Signers whose cans may run this way; absent: any the trust policy accepts.
    #[serde(default)]
    signers: Option<Vec<SignerAllow>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum NetworkAllow {
    #[default]
    None,
    Word(String),
    Hosts(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerAllow {
    /// An identity, or a prefix ending in `*`.
    identity: String,
    issuer: Option<String>,
}

impl Within {
    /// Reads and checks a policy file.
    pub fn load(file: &Path) -> Result<Within, String> {
        let text = std::fs::read_to_string(file)
            .map_err(|e| format!("can't read {}: {e}", file.display()))?;
        Within::parse(&text).map_err(|e| format!("{}: {e}", file.display()))
    }

    fn parse(text: &str) -> Result<Within, String> {
        let w: Within = toml::from_str(text).map_err(|e| e.to_string())?;
        if let NetworkAllow::Word(word) = &w.allow.network
            && word != "none"
            && word != "any"
        {
            return Err(format!(
                "network = \"{word}\": write \"none\", \"any\" or a list of hosts"
            ));
        }
        if let NetworkAllow::Hosts(hosts) = &w.allow.network {
            for h in hosts {
                cant_manifest::net::HostPort::parse(h)
                    .map_err(|e| format!("network: `{h}` {e}"))?;
            }
        }
        for p in w.allow.fs_ro.iter().chain(&w.allow.fs_rw) {
            cant_manifest::PathSpec::parse(p, false).map_err(|e| format!("fs: {e}"))?;
        }
        Ok(w)
    }

    /// The envelope as rights, with paths resolved like `resolve` resolves the can's.
    fn rights(&self, resolve: &dyn Fn(&str) -> String) -> Rights {
        let a = &self.allow;
        let set = |v: &[String]| v.iter().map(|p| resolve(p)).collect();
        Rights {
            read: set(&a.fs_ro),
            write: set(&a.fs_rw),
            network: match &a.network {
                NetworkAllow::Word(w) if w == "any" => cant_policy::Net::Any,
                NetworkAllow::Hosts(hosts) => cant_policy::Net::Hosts {
                    hosts: hosts
                        .iter()
                        .filter_map(|h| cant_manifest::net::HostPort::parse(h).ok())
                        .map(|h| h.to_string())
                        .collect(),
                    from_env: BTreeSet::new(),
                },
                _ => cant_policy::Net::None,
            },
            unix_sockets: a.unix_sockets,
            chmod_by_path: a.chmod_by_path,
            exec: set(&a.exec),
            cants: a.cants.iter().cloned().collect(),
            env: a.env.iter().cloned().collect(),
        }
    }

    /// Whether the can `record` describes, asking for `rights`, falls within the envelope.
    /// `resolve` turns a path as written (`$CWD`, `~/x`) into the path this run would use;
    /// `hosts_enforced`: an allow list is enforced here (otherwise it counts as any host).
    /// `Err` names the first thing outside it.
    pub fn check(
        &self,
        record: &Record,
        rights: &Rights,
        resolve: &dyn Fn(&str) -> String,
        hosts_enforced: bool,
    ) -> Result<(), String> {
        if let Some(signers) = &self.allow.signers {
            let ok = record.signer.as_ref().is_some_and(|s| {
                signers.iter().any(|a| {
                    let identity = match a.identity.strip_suffix('*') {
                        Some(prefix) => s.starts_with(prefix),
                        None => *s == a.identity,
                    };
                    identity && (a.issuer.is_none() || a.issuer == record.issuer)
                })
            });
            if !ok {
                return Err(format!(
                    "is {}, not by a signer it allows",
                    signer_text(&record.signer, &record.issuer)
                ));
            }
        }
        let mut wants = rights.clone();
        for set in [&mut wants.read, &mut wants.write, &mut wants.exec] {
            *set = set.iter().map(|p| resolve(p)).collect();
        }
        if !hosts_enforced && matches!(wants.network, cant_policy::Net::Hosts { .. }) {
            wants.network = cant_policy::Net::Any;
        }
        match wants.added_to(&self.rights(resolve)).added_lines().first() {
            None => Ok(()),
            Some(line) => Err(format!("wants to {}", line.text)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cant_policy::Net;

    fn record(index: &str, signer: Option<&str>, logged: Option<i64>) -> Record {
        Record {
            index: index.into(),
            signer: signer.map(Into::into),
            issuer: signer.map(|_| "https://issuer".into()),
            logged,
            entry: "x/* (built in)".into(),
        }
    }

    fn rights(write: &[&str]) -> Rights {
        Rights {
            write: write.iter().map(|s| s.to_string()).collect(),
            ..Rights::default()
        }
    }

    #[test]
    fn each_decision() {
        let r1 = record("sha256:1", Some("me"), Some(100));
        let small = rights(&["$CWD"]);
        assert_eq!(
            decide(None, &r1, &small),
            Decision::Ask {
                added: None,
                previous: None
            }
        );
        let a = accept(None, &r1, &small, "prompt", 5);
        assert_eq!(decide(Some(&a), &r1, &small), Decision::Run);
        // A newer digest, nothing new.
        let r2 = record("sha256:2", Some("me"), Some(200));
        assert_eq!(
            decide(Some(&a), &r2, &rights(&["$CWD/x"])),
            Decision::Updated
        );
        // More rights: only the difference.
        let big = rights(&["$CWD", "~/.cache"]);
        assert_eq!(
            decide(Some(&a), &r2, &big),
            Decision::Ask {
                added: Some(rights(&["~/.cache"])),
                previous: None
            }
        );
        // Another signer: everything, with the previous one named.
        let other = record("sha256:3", Some("you"), Some(300));
        assert_eq!(
            decide(Some(&a), &other, &small),
            Decision::Ask {
                added: None,
                previous: Some("signed by me (https://issuer)".into())
            }
        );
        // Older than what was approved.
        let old = record("sha256:0", Some("me"), Some(50));
        assert_eq!(
            decide(Some(&a), &old, &small),
            Decision::Downgrade {
                approved: 100,
                this: 50
            }
        );
        // Unsigned cans have no time; a new digest with nothing new runs.
        let u = record("sha256:u", None, None);
        let ua = accept(None, &u, &small, "prompt", 5);
        assert_eq!(
            decide(Some(&ua), &record("sha256:v", None, None), &small),
            Decision::Updated
        );
    }

    #[test]
    fn accepting_keeps_digests_for_the_same_signer_only() {
        let r1 = record("sha256:1", Some("me"), Some(100));
        let a = accept(None, &r1, &rights(&[]), "prompt", 5);
        let r2 = record("sha256:2", Some("me"), Some(90));
        let b = accept(Some(a.clone()), &r2, &rights(&["$CWD"]), "cant approve", 6);
        assert_eq!(
            b.digests,
            BTreeSet::from(["sha256:1".to_string(), "sha256:2".into()])
        );
        assert_eq!(b.logged, Some(100));
        assert_eq!(b.how, "cant approve");
        assert_eq!(b.rights, rights(&["$CWD"]));
        let other = record("sha256:3", Some("you"), Some(10));
        let c = accept(Some(b), &other, &rights(&[]), "prompt", 7);
        assert_eq!(c.digests, BTreeSet::from(["sha256:3".to_string()]));
        assert_eq!(c.logged, Some(10));
        assert_eq!(c.signer.as_deref(), Some("you"));
    }

    #[test]
    fn approvals_round_trip_and_revoke() {
        let dir = tempfile::tempdir().expect("tempdir");
        let r: Reference = "ghcr.io/cantainer/server-memory:2.2.1"
            .parse()
            .expect("reference");
        let file = path(dir.path(), &r).expect("path");
        assert_eq!(
            file,
            dir.path()
                .join("cantainer/approvals/ghcr.io/cantainer/server-memory.toml")
        );
        assert_eq!(load(&file), Ok(None));
        let rec = record("sha256:1", None, None);
        let a = accept(None, &rec, &rights(&["$CWD"]), "prompt", 5);
        save(&file, &a).expect("save");
        assert_eq!(load(&file), Ok(Some(a)));
        assert_eq!(revoke(&file), Ok(true));
        assert_eq!(revoke(&file), Ok(false));
        // Damaged or unreadable files are errors, not "no approval".
        std::fs::write(&file, "rights = 3").expect("write");
        assert!(load(&file).is_err());
        assert!(load(dir.path()).is_err());
        assert!(revoke(dir.path()).is_err());
        // Nowhere to write.
        let blocked = dir
            .path()
            .join("cantainer/approvals/ghcr.io/cantainer/server-memory.toml/x");
        assert!(save(&blocked, &accept(None, &rec, &Rights::default(), "p", 1)).is_err());
        assert!(
            save(
                Path::new("/"),
                &accept(None, &rec, &Rights::default(), "p", 1)
            )
            .is_err()
        );
        // A directory where the file should be: refused, and nothing is left behind.
        let taken = dir.path().join("taken.toml");
        std::fs::create_dir_all(taken.join("x")).expect("mkdir");
        assert!(save(&taken, &accept(None, &rec, &Rights::default(), "p", 1)).is_err());
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .expect("ls")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(left.len(), 2, "{left:?}");
    }

    #[test]
    fn questions_show_everything_or_the_difference() {
        let rec = record("sha256:1", Some("me"), Some(1));
        let r = Rights {
            network: Net::Any,
            ..rights(&["$CWD"])
        };
        let full = question(
            "t 1 (r.io/t:1)",
            &rec,
            &r,
            &Decision::Ask {
                added: None,
                previous: None,
            },
        );
        assert_eq!(
            full,
            "t 1 (r.io/t:1)\nsigned by me (https://issuer)\nwants:\n    read and write $CWD\n  \
             ! network: any host\n"
        );
        let diff = question(
            "t 2 (r.io/t:2)",
            &rec,
            &r,
            &Decision::Ask {
                added: Some(Rights {
                    network: Net::Any,
                    ..Rights::default()
                }),
                previous: Some("unsigned".into()),
            },
        );
        assert_eq!(
            diff,
            "warning: you approved this repository's cans as unsigned; this one is signed by \
             me (https://issuer)\nt 2 (r.io/t:2)\nsigned by me (https://issuer)\nnow also \
             wants:\n  ! network: any host\n"
        );
        assert_eq!(signer_text(&Some("k".into()), &None), "signed by k");
    }

    #[test]
    fn only_yes_approves() {
        for (answer, yes) in [
            ("y\n", true),
            ("YES\n", true),
            (" yes \n", true),
            ("\n", false),
            ("n\n", false),
            ("", false),
            ("yep\n", false),
        ] {
            let mut out = Vec::new();
            assert_eq!(
                ask(&mut answer.as_bytes(), &mut out, "q?\n"),
                yes,
                "{answer:?}"
            );
            assert_eq!(out, b"q?\nAllow? [y/N] ");
        }
        // A terminal that can't be written to approves nothing.
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("gone"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(!ask(&mut "y\n".as_bytes(), &mut Broken, "q"));
        // Nor one that can't be read.
        struct Unreadable;
        impl std::io::Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("gone"))
            }
        }
        let mut input = std::io::BufReader::new(Unreadable);
        assert!(!ask(&mut input, &mut Vec::new(), "q"));
        assert!(now() > 1_700_000_000);
    }

    fn resolve(p: &str) -> String {
        p.replace("$CWD", "/w").replace('~', "/h")
    }

    #[test]
    fn within_a_policy_or_naming_what_is_not() {
        let w = Within::parse(
            "[allow]\nfs_rw = [\"$CWD\"]\nfs_ro = [\"/etc/ssl\"]\nexec = [\"git\"]\n\
             network = [\"api.github.com\"]\nenv = [\"TOKEN\"]\n\
             signers = [{ identity = \"https://github.com/acme/*\", issuer = \"https://issuer\" }]\n",
        )
        .expect("policy");
        let acme = Record {
            signer: Some("https://github.com/acme/x".into()),
            ..record("sha256:1", Some("x"), None)
        };
        let ok = Rights {
            read: BTreeSet::from(["/etc/ssl/certs".to_string(), "/w/src".into()]),
            write: BTreeSet::from(["/w/x".to_string()]),
            network: Net::Hosts {
                hosts: BTreeSet::from(["api.github.com:443".to_string()]),
                from_env: BTreeSet::new(),
            },
            exec: BTreeSet::from(["git".to_string()]),
            env: BTreeSet::from(["TOKEN".to_string()]),
            ..Rights::default()
        };
        assert_eq!(w.check(&acme, &ok, &resolve, true), Ok(()));
        // Written differently, resolved the same: `$CWD/x` is the policy's `/w/x`.
        let same = Rights {
            write: BTreeSet::from(["$CWD/x".to_string()]),
            ..Rights::default()
        };
        assert_eq!(w.check(&acme, &same, &resolve, true), Ok(()));
        // An allow list that can't be enforced here counts as any host.
        assert_eq!(
            w.check(&acme, &ok, &resolve, false),
            Err("wants to network: any host".into())
        );
        let more = Rights {
            write: BTreeSet::from(["~/.cache".to_string()]),
            ..ok.clone()
        };
        assert_eq!(
            w.check(&acme, &more, &resolve, true),
            Err("wants to read and write /h/.cache".into())
        );
        // Signers: the prefix and the issuer both count; unsigned never matches.
        let other = record("sha256:1", Some("https://github.com/evil/x"), None);
        assert!(
            w.check(&other, &ok, &resolve, true)
                .expect_err("signer")
                .contains("not by a signer it allows")
        );
        let wrong_issuer = Record {
            issuer: Some("https://other".into()),
            ..acme.clone()
        };
        assert!(w.check(&wrong_issuer, &ok, &resolve, true).is_err());
        assert!(
            w.check(&record("sha256:1", None, None), &ok, &resolve, true)
                .is_err()
        );
        let exact = Within::parse("[allow]\nsigners = [{ identity = \"me\" }]\n").expect("policy");
        assert_eq!(
            exact.check(
                &record("d", Some("me"), None),
                &Rights::default(),
                &resolve,
                true
            ),
            Ok(())
        );
        assert!(
            exact
                .check(
                    &record("d", Some("me2"), None),
                    &Rights::default(),
                    &resolve,
                    true
                )
                .is_err()
        );
        // Without signers, any signer the trust policy accepted; "any" covers every network.
        let any = Within::parse("[allow]\nnetwork = \"any\"\nunix_sockets = true\nchmod_by_path = true\ncants = [\"cat\"]\n")
            .expect("policy");
        let net = Rights {
            network: Net::Any,
            unix_sockets: true,
            chmod_by_path: true,
            cants: BTreeSet::from(["cat".to_string()]),
            ..Rights::default()
        };
        assert_eq!(any.check(&other, &net, &resolve, false), Ok(()));
        let none = Within::parse("[allow]\nnetwork = \"none\"\n").expect("policy");
        assert_eq!(
            none.check(&other, &net, &resolve, true),
            Err("wants to network: any host".into())
        );
        assert!(Within::parse("").expect_err("no [allow]").contains("allow"));
    }

    #[test]
    fn policy_files_are_strict() {
        for (text, says) in [
            ("[allow]\nnetwork = \"some\"\n", "write \"none\""),
            ("[allow]\nnetwork = [\"10.0.0.1:1:2\"]\n", "network:"),
            ("[allow]\nfs_rw = [\"relative\"]\n", "fs:"),
            ("[allow]\nmax_closure_age_days = 3\n", "unknown field"),
            ("[allow]\nnetwork = 3\n", "did not match"),
        ] {
            let e = Within::parse(text).expect_err(text);
            assert!(e.contains(says), "{text}: {e}");
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("p.toml");
        assert!(
            Within::load(&file)
                .expect_err("missing")
                .contains("can't read")
        );
        std::fs::write(&file, "[allow]\nbad = 1\n").expect("write");
        assert!(Within::load(&file).expect_err("bad").contains("p.toml: "));
        std::fs::write(&file, "[allow]\n").expect("write");
        assert_eq!(Within::load(&file), Ok(Within::default()));
    }
}
