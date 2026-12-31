#!/usr/bin/env python3
"""Cantainer's dependencies and workflows through OMG Security (https://security.getomg.dev):
report only (design/OMG-SECURITY.md).

    omg.py deps [--root DIR] [--npm-version X.Y.Z] [--sarif OUT] [--json OUT]
        Cargo.lock's crates.io packages, the docs' pinned Python packages
        (requirements-docs.txt, requirements-mike.txt) and our npm packages at the last
        release (`git describe`), in one batch audit.
    omg.py workflows [--root DIR] [--sarif OUT] [--json OUT] [FILE...]
        The workflow files (default: .github/workflows/*.yml and packaging/nix/nur's).
    omg.py sbom [--sarif OUT] [--json OUT] SBOM.json
        A CycloneDX SBOM (the release's), through the batch audit of its purls.
    omg.py published [--root DIR] [--npm-version X.Y.Z] [--sarif OUT] [--json OUT]
        What every registry channel serves, at the last release: our crates on crates.io, our
        npm packages, `canx` on PyPI (malware records and OMG's analysis of the published files).
    omg.py channel-workflows [--sarif OUT] [--json OUT]
        The workflows (and setup-cant's action.yml) of the repositories that deliver the other
        channels: setup-cant, homebrew-tap, packages (APT/RPM, install.sh), nur-packages.
    omg.py --self-test

A Markdown report goes to stdout (for $GITHUB_STEP_SUMMARY). The verdict is one of three, and
never two of them at once:

  clean       every package was looked up by its exact version and nothing was found;
  findings    something was found (listed, with what is or isn't known about the rest);
  incomplete  the scan can't vouch for everything: an HTTP error, a 422, a 429 after the waits
              it asks for, a partial audit (X-OMG-Audit-Partial), a match that isn't exact,
              a result limit reached, unresolved ("scoped") advisories, or a package it doesn't
              know or that can't be asked about (a git pin). Incomplete with findings is
              "findings" in the verdict's first word and "incomplete" in its second.

An incomplete scan's SARIF says so: `invocations[0].executionSuccessful` is false and the
reasons are its notifications, so code scanning and Can Hub never show it as clean.

Monitoring mode: the exit status is 0 whatever was found or missed (2 for wrong usage). With
$GITHUB_OUTPUT set, `verdict=` is written there too; with $GITHUB_ACTIONS, an annotation.

OMG_API_KEY, if set, is sent as a bearer token (the free account's rate limit); without it, the
public tier. The key is never printed. Only public package coordinates and workflow files of a
public repository are sent.
"""

import json
import math
import os
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request

API = "https://security.getomg.dev"
AGENT = "cantainer-ci (+https://github.com/cantainer/cantainer)"
BATCH = 500          # the batch audit's limit
WAITS = 3            # 429s waited out before the scan counts as incomplete
MAX_WAIT = 120       # seconds, at most, for one Retry-After
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# The launcher. Its platform packages hold the `cant` binary, whose crates are Cargo.lock's
# (asked about above), so they're listed as covered, not asked about: OMG can't analyse a binary.
NPM_PACKAGES = ["@cantainer/canx"]
NPM_COVERED = ["@cantainer/canx-linux-x64", "@cantainer/canx-linux-arm64",
               "@cantainer/canx-darwin-arm64"]
OSV = "https://api.osv.dev/v1/querybatch"
OSV_QUERY = "https://api.osv.dev/v1/query"
# Ecosystems sent by name. A distribution needs its release ("Debian:13"): without it OMG
# answers with no advisories and HTTP 200, a false clean (design/OMG-SECURITY.md).
ECOSYSTEMS = {"crates.io", "npm", "PyPI", "Go"}
PARTIAL_RETRIES = 2  # a partial audit OMG calls retryable is asked again this often
PARTIAL_WAIT = 20
PYTHON_FILES = ["requirements-docs.txt", "requirements-mike.txt"]
# The repositories that deliver channels besides the registries and the GitHub release, and the
# files of theirs that run code: their workflows, and setup-cant's composite action.
CHANNEL_REPOS = {"cantainer/setup-cant": ["action.yml"], "cantainer/homebrew-tap": [],
                 "cantainer/packages": [], "cantainer/nur-packages": []}
LEVEL_SCORES = {"critical": 9.5, "high": 8.0, "moderate": 5.5, "medium": 5.5, "low": 2.0}


# --- what to ask about -------------------------------------------------------------------

def cargo_packages(lock_text):
    """crates.io packages in a Cargo.lock: ([coordinate], [not checkable label])."""
    lock = tomllib.loads(lock_text)
    found, other = [], []
    for p in lock.get("package", []):
        source = p.get("source")
        if source is None:
            continue  # the workspace's own crates
        if source == CRATES_IO:
            found.append({"ecosystem": "crates.io", "name": p["name"], "version": p["version"]})
        else:
            other.append(f"{p['name']} {p['version']} ({source.split('+', 1)[0]} source)")
    return found, other


def python_packages(text):
    """Pinned `name==version` lines of a requirements file; anything else that names a package
    (a git or URL pin) can't be looked up by version."""
    found, other, pins = [], [], []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().rstrip("\\").strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s;]+)", line)
        git = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*@\s*git\+(\S+?)@([0-9a-f]{40})\b", line)
        if m:
            found.append({"ecosystem": "PyPI", "name": m.group(1).lower(), "version": m.group(3)})
        elif git:
            pins.append({"name": git.group(1).lower(), "repo": git.group(2), "commit": git.group(3)})
        elif re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*", line):
            name = re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*", line).group(0)
            other.append(f"{name} (not pinned to a release or a commit: {line[:80]})")
    return found, other, pins


def last_release(root):
    """X.Y.Z of the newest release tag reachable from HEAD."""
    out = subprocess.run(["git", "-C", root, "describe", "--tags", "--abbrev=0", "--match",
                          "v[0-9]*.[0-9]*.[0-9]*"], capture_output=True, text=True, check=True)
    return out.stdout.strip().removeprefix("v")


def npm_packages(version):
    return [{"ecosystem": "npm", "name": n, "version": version} for n in NPM_PACKAGES]


def published_crates(root):
    """Names of the workspace's crates that are published (not `publish = false`)."""
    names = []
    crates = os.path.join(root, "crates")
    for d in sorted(os.listdir(crates)):
        path = os.path.join(crates, d, "Cargo.toml")
        if os.path.exists(path):
            with open(path, "rb") as f:
                package = tomllib.load(f).get("package", {})
            if package.get("publish", True) is not False:
                names.append(package["name"])
    return names


def published_packages(root, version):
    """Every package a registry serves for this release."""
    return ([{"ecosystem": "crates.io", "name": n, "version": version} for n in published_crates(root)]
            + [{"ecosystem": "npm", "name": n, "version": version} for n in NPM_PACKAGES + NPM_COVERED]
            + [{"ecosystem": "PyPI", "name": "canx", "version": version}])


def github_get(url):
    headers = {"User-Agent": AGENT, "Accept": "application/vnd.github+json"}
    token = os.environ.get("GH_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        return r.read()


def channel_files(get=github_get):
    """[(display path, content)] of the channel repositories' code-running files, from their
    default branches; and the reasons any couldn't be read."""
    files, reasons = [], []
    for repo, extra in CHANNEL_REPOS.items():
        try:
            listing = json.loads(get(f"https://api.github.com/repos/{repo}/contents/.github/workflows"))
            paths = [e["path"] for e in listing if e.get("name", "").endswith((".yml", ".yaml"))]
        except urllib.error.HTTPError as e:
            if e.code != 404:  # a repository without workflows has no such directory
                reasons.append(f"couldn't list {repo}'s workflows: HTTP {e.code}")
                continue
            paths = []
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            reasons.append(f"couldn't list {repo}'s workflows: {e}")
            continue
        for path in extra + sorted(paths):
            try:
                content = get(f"https://raw.githubusercontent.com/{repo}/HEAD/{path}").decode("utf-8")
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
                reasons.append(f"couldn't read {repo}/{path}: {e}")
                continue
            files.append((f"channels/{repo.split('/', 1)[1]}/{path}", content))
    return files, reasons


PURL_ECOSYSTEMS = {"cargo": "crates.io", "npm": "npm", "pypi": "PyPI", "golang": "Go"}
DEBIAN_RELEASES = {"bookworm": "12", "trixie": "13", "forky": "14"}


def prop(c, name):
    for p in c.get("properties") or []:
        if p.get("name") == name:
            return p.get("value")
    return None


def debian_source(c):
    """(source name, source version) of a Debian package in a can's SBOM: its
    `cantainer:source-package`/`-version` (cant 0.0.40+), else its `.dsc` reference, else its
    own name and version (as the cans' ci/osv.py does)."""
    name, version = prop(c, "cantainer:source-package"), prop(c, "cantainer:source-version")
    if name and version:
        return name, version
    for ref in c.get("externalReferences") or []:
        m = re.search(r"/([^/_]+)_([^/]+)\.dsc$", ref.get("url", ""))
        if m:
            src, ver = m.group(1), m.group(2)
            binary = c.get("version") or ""
            if ":" in binary and ":" not in ver:
                epoch, rest = binary.split(":", 1)
                if rest == ver or rest.startswith(ver + "+b"):
                    ver = f"{epoch}:{ver}"
            return src, ver
    return c.get("name"), c.get("version")


def debian_ecosystem(distro):
    """"Debian:13" for distro=debian-13 or debian-trixie; bare "Debian" when the release can't
    be told, which the scan then reports as a gap (a distribution needs its release)."""
    release = (distro or "").removeprefix("debian-")
    release = DEBIAN_RELEASES.get(release, release)
    return f"Debian:{release}" if release.isdigit() else "Debian"


def sbom_packages(sbom):
    """Packages of a CycloneDX SBOM by purl ([coordinate], [not checkable label]): crates, npm,
    PyPI and Go packages by name and version, Debian packages by their source package and
    release. A file that names its package (`cantainer:package`) is that package's."""
    found, other, seen = [], [], set()
    todo = list(sbom.get("components", []))
    while todo:
        c = todo.pop(0)
        todo.extend(c.get("components") or [])
        purl = c.get("purl") or ""
        if not purl and prop(c, "cantainer:package"):
            continue
        m = re.match(r"^pkg:([^/]+)/([^@?#]+)@([^?#]+)(?:\?([^#]*))?", purl)
        kind = m.group(1) if m else None
        if kind == "deb":
            qualifiers = dict(q.split("=", 1) for q in (m.group(4) or "").split("&") if "=" in q)
            name, version = debian_source(c)
            coordinate = {"ecosystem": debian_ecosystem(qualifiers.get("distro")), "name": name,
                          "version": version}
        elif kind in PURL_ECOSYSTEMS:
            coordinate = {"ecosystem": PURL_ECOSYSTEMS[kind], "name": urllib.request.unquote(m.group(2)),
                          "version": urllib.request.unquote(m.group(3))}
        else:
            other.append(f"{c.get('name', '?')} {c.get('version') or ''} ({purl or 'no purl'})".replace("  ", " "))
            continue
        key = (coordinate["ecosystem"], coordinate["name"], coordinate["version"])
        if key not in seen:
            seen.add(key)
            found.append(coordinate)
    return found, other


def workflow_files(root):
    out = []
    for d in (".github/workflows", "packaging/nix/nur/.github/workflows"):
        full = os.path.join(root, d)
        if os.path.isdir(full):
            out += [os.path.join(d, f) for f in sorted(os.listdir(full)) if f.endswith((".yml", ".yaml"))]
    return out


# --- asking ------------------------------------------------------------------------------

class Incomplete(Exception):
    """The service didn't give a whole answer."""


def http_post(path, body, sleep=time.sleep, opener=urllib.request.urlopen):
    """(status headers dict, JSON body) of a POST; 429s waited out WAITS times."""
    headers = {"Content-Type": "application/json", "User-Agent": AGENT}
    key = os.environ.get("OMG_API_KEY", "").strip()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = json.dumps(body).encode()
    for attempt in range(WAITS + 1):
        req = urllib.request.Request(API + path, data=data, method="POST", headers=headers)
        try:
            with opener(req, timeout=120) as r:
                return {k.lower(): v for k, v in r.headers.items()}, json.load(r)
        except urllib.error.HTTPError as e:
            problem = problem_of(e)
            if e.code == 429 and attempt < WAITS:
                wait = retry_after(e.headers.get("Retry-After"))
                sleep(wait)
                continue
            raise Incomplete(f"HTTP {e.code} from {path}{': ' + problem if problem else ''}") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            raise Incomplete(f"no answer from {path}: {e}") from None
    raise Incomplete(f"rate-limited by {path}")  # pragma: no cover (the loop returns or raises)


def retry_after(value):
    try:
        return max(1, min(MAX_WAIT, int(value)))
    except (TypeError, ValueError):
        return 60


def problem_of(e):
    """The `code` or `title` of an RFC 9457 problem body, if there is one."""
    try:
        body = json.loads(e.read().decode("utf-8", "replace"))
        return str(body.get("code") or body.get("title") or "")[:120]
    except Exception:
        return ""


# --- the packages report -----------------------------------------------------------------

def cvss3_score(vector):
    """The CVSS 3.x base score of a vector string, or None."""
    m = re.match(r"^CVSS:3\.[01]/(.*)$", vector or "")
    if not m:
        return None
    try:
        v = dict(p.split(":", 1) for p in m.group(1).split("/"))
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[v["AV"]]
        ac = {"L": 0.77, "H": 0.44}[v["AC"]]
        ui = {"N": 0.85, "R": 0.62}[v["UI"]]
        changed = v["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[v["PR"]]
        c, i, a = ({"H": 0.56, "L": 0.22, "N": 0.0}[v[k]] for k in ("C", "I", "A"))
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploit = 8.22 * av * ac * pr * ui
    base = min(1.08 * (impact + exploit), 10) if changed else min(impact + exploit, 10)
    return math.ceil(base * 10 - 1e-9) / 10


def score_of(severity):
    """A security-severity (0-10) from OMG's severity: a CVSS 3 vector or a level name."""
    s = cvss3_score(severity)
    if s is not None:
        return s
    return LEVEL_SCORES.get(str(severity or "").strip().lower())


def audit_packages(packages, post=http_post, osv=None, sleep=time.sleep):
    """Ask about every package in batches: (findings, reasons the scan is incomplete, notes)."""
    findings, reasons, notes = [], [], []
    for start in range(0, len(packages), BATCH):
        batch = packages[start:start + BATCH]
        try:
            headers, body = post("/api/v1/packages/audit", {"packages": batch})
            for _ in range(PARTIAL_RETRIES):
                if not (partial(headers) and retryable(body)):
                    break
                sleep(PARTIAL_WAIT)
                headers, body = post("/api/v1/packages/audit", {"packages": batch})
        except Incomplete as e:
            reasons.append(str(e))
            continue
        findings += body.get("findings", [])
        scoped = body.get("scoped_advisories") or []
        if scoped:
            settled, left, note = settle(scoped, osv or osv_ids)
            findings += settled
            body = dict(body, scoped_advisories=left)
            if note:
                notes.append(note)
        reasons += batch_gaps(batch, headers, body)
        note = behaviour_note(batch, headers, body)
        if note:
            notes.append(note)
    return findings, reasons, notes


def partial(headers):
    return headers.get("x-omg-audit-partial", "false").lower() != "false"


def retryable(body):
    verdict = (body.get("policy_evaluation") or {}).get("verdict") or {}
    return bool(verdict.get("retryable"))


def osv_ids(queries):
    """OSV's advisory ids for each {ecosystem, name, version}, in order (one batch call)."""
    req = urllib.request.Request(OSV, method="POST", headers={"Content-Type": "application/json",
                                                               "User-Agent": AGENT},
                                 data=json.dumps({"queries": [
                                     {"package": {"name": q["name"], "ecosystem": q["ecosystem"]},
                                      "version": q["version"]} for q in queries]}).encode())
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            results = json.load(r).get("results", [])
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        raise Incomplete(f"OSV didn't answer: {e}") from None
    if len(results) != len(queries) or any(r.get("next_page_token") for r in results):
        raise Incomplete("OSV's answer didn't cover every query")
    return [{v["id"] for v in r.get("vulns", [])} for r in results]


def osv_commit(pin, opener=urllib.request.urlopen):
    """OSV's advisories for a git commit (its GIT ranges): [{id, summary}]."""
    req = urllib.request.Request(OSV_QUERY, method="POST", headers={"Content-Type": "application/json",
                                                                     "User-Agent": AGENT},
                                 data=json.dumps({"commit": pin["commit"]}).encode())
    try:
        with opener(req, timeout=120) as r:
            body = json.load(r)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        raise Incomplete(f"OSV didn't answer for {pin['name']}'s commit: {e}") from None
    if body.get("next_page_token"):
        raise Incomplete(f"OSV's answer for {pin['name']}'s commit was cut short")
    return body.get("vulns", [])


def pins_checked(pins, ask=osv_commit):
    """Git pins looked up by commit in OSV: (findings, reasons, notes)."""
    findings, reasons, notes = [], [], []
    for pin in pins:
        try:
            vulns = ask(pin)
        except Incomplete as e:
            reasons.append(str(e))
            continue
        for v in vulns:
            findings.append({"id": v.get("id"), "ecosystem": "git", "package_name": pin["name"],
                             "queried_version": pin["commit"][:12], "summary": v.get("summary"),
                             "fixed_versions": [], "severity": "", "settled_by": "OSV",
                             "detail_url": f"https://osv.dev/vulnerability/{v.get('id')}"})
        notes.append(f"{pin['name']} is pinned to commit {pin['commit'][:12]} of {pin['repo']}: "
                     f"looked up by commit in OSV, {len(vulns)} advisories")
    return findings, reasons, notes


CANONICAL = {"crates.io": "crates.io", "npm": "npm", "pypi": "PyPI", "go": "Go"}


def canonical(ecosystem):
    """An ecosystem as OSV spells it: OMG echoes some advisories as `debian:13` or `pypi`, which
    OSV refuses (HTTP 400)."""
    e = (ecosystem or "").strip()
    if e.lower().startswith("debian:"):
        return "Debian:" + e.split(":", 1)[1]
    return CANONICAL.get(e.lower(), e)


def settle(scoped, ask):
    """Advisories OMG couldn't resolve for a version, settled by OSV for that exact version:
    (those that affect it, as findings; those OSV couldn't settle; a note)."""
    key = lambda a: (canonical(a.get("ecosystem")), a.get("package_name"), a.get("queried_version"))
    keys = sorted({key(a) for a in scoped})
    try:
        ids = dict(zip(keys, ask([{"ecosystem": e, "name": n, "version": v} for e, n, v in keys])))
    except Incomplete:
        return [], scoped, ""
    affects, cleared = [], 0
    for a in scoped:
        known = ids[key(a)]
        if {a.get("id"), *(a.get("aliases") or [])} & known:
            affects.append(dict(a, settled_by="OSV"))
        else:
            cleared += 1
    note = (f"{len(scoped)} advisories OMG couldn't resolve for the versions asked about were "
            f"settled by OSV: {cleared} don't affect them, {len(affects)} do") if scoped else ""
    return affects, [], note


def batch_gaps(batch, headers, body):
    """Why one batch's answer doesn't cover all of it (empty when it does)."""
    gaps = []
    odd = sorted({p["ecosystem"] for p in batch if p["ecosystem"] not in ECOSYSTEMS
                  and not re.fullmatch(r"Debian:\d+", p["ecosystem"])})
    if odd:
        gaps.append(f"ecosystems it can't be trusted to place: {', '.join(odd)}")
    scope = headers.get("x-omg-match-scope", "")
    if scope != "exact_version":
        gaps.append(f"matches weren't by exact version (X-OMG-Match-Scope: {scope or 'missing'})")
    if headers.get("x-omg-result-limit-reached", "false").lower() != "false" or body.get("result_limit_reached"):
        gaps.append("the result limit was reached, so findings may be missing")
    if body.get("queried") != len(batch):
        gaps.append(f"{body.get('queried')} of {len(batch)} packages were queried")
    scoped = body.get("scoped_advisories") or []
    if scoped:
        gaps.append(f"{len(scoped)} advisories couldn't be resolved for the versions asked about")
    return gaps


def behaviour_note(batch, headers, body):
    """OMG's behaviour analysis (malware heuristics) runs on a sample of a batch and flags the
    audit partial when it does (X-OMG-Audit-Partial): a note about that analysis, not a gap in
    the advisory lookup, which the match scope, result limit, count and scoped advisories judge."""
    analysed = body.get("behavior") or []
    unavailable = sorted({batch[b["package_index"]]["name"] for b in analysed
                          if (b.get("report") or {}).get("status") == "unavailable"
                          and 0 <= b.get("package_index", -1) < len(batch)})
    if not partial(headers) and not unavailable:
        return ""
    return (f"behaviour analysis (OMG's malware heuristics) covered {len(analysed) - len(unavailable)} "
            f"of {len(batch)} packages{' (unavailable for ' + ', '.join(unavailable[:10]) + ')' if unavailable else ''}; "
            "known advisories, malware records included, were looked up for all of them")


def verdict(findings, reasons):
    if reasons:
        return "findings, incomplete" if findings else "incomplete"
    return "findings" if findings else "clean"


def packages_report(title, packages, uncheckable, post=http_post, osv=None, covered=(),
                    sleep=time.sleep, pins=(), commit=osv_commit):
    findings, reasons, notes = (audit_packages(packages, post, osv, sleep) if packages
                                else ([], [], []))
    if pins:
        f, r, n = pins_checked(pins, commit)
        findings, reasons, notes = findings + f, reasons + r, notes + n
    if covered:
        notes.append(f"covered by Cargo.lock: {', '.join(covered)} (they hold the cant binary)")
    if uncheckable:
        reasons.append(f"{len(uncheckable)} can't be looked up by version: {', '.join(uncheckable[:20])}")
    if not packages:
        reasons.append("no package to ask about")
    return {"title": title, "kind": "packages", "asked": len(packages), "findings": findings,
            "reasons": reasons, "notes": notes, "verdict": verdict(findings, reasons)}


# --- the workflows report ----------------------------------------------------------------

def workflows_report(root, files, post=http_post, contents=None, title="Workflows"):
    """Workflow files by path under `root`, or `contents` [(path, text)] given directly."""
    contents = contents if contents is not None else [
        (f, open(os.path.join(root, f), encoding="utf-8").read()) for f in files]
    files = [p for p, _ in contents]
    body = {"files": [{"path": p, "content": c} for p, c in contents]}
    reasons, findings = [], []
    if not files:
        reasons.append("no workflow file")
    else:
        try:
            _, answer = post("/api/v1/workflows/audit", body)
            findings = answer.get("findings", [])
            if answer.get("truncated"):
                reasons.append("the answer was truncated (per-file or total finding limit)")
            if answer.get("files_scanned") != len(files):
                reasons.append(f"{answer.get('files_scanned')} of {len(files)} files were scanned")
        except Incomplete as e:
            reasons.append(str(e))
    return {"title": title, "kind": "workflows", "asked": len(files), "findings": findings,
            "reasons": reasons, "verdict": verdict(findings, reasons)}


# --- output ------------------------------------------------------------------------------

def markdown(report):
    out = [f"### OMG Security: {report['title']}", "",
           f"**Verdict: {report['verdict']}** ({report['asked']} "
           f"{'files' if report['kind'] == 'workflows' else 'packages'} asked about; monitoring "
           "mode, nothing blocks)", ""]
    if report["findings"]:
        if report["kind"] == "workflows":
            out += ["| Rule | Severity | Where | Title |", "|---|---|---|---|"]
            for f in report["findings"]:
                out.append(f"| `{f.get('rule_id')}` | {f.get('severity')} | {f.get('path')}:{f.get('line')} "
                           f"| {cell(f.get('title'))} |")
        else:
            out += ["| Package | Version | Advisory | Severity | Fixed in |", "|---|---|---|---|---|"]
            for f in report["findings"]:
                score = score_of(f.get("severity"))
                out.append(f"| {f.get('ecosystem')} {f.get('package_name')} | {f.get('queried_version')} "
                           f"| [{f.get('id')}]({f.get('detail_url') or ''}) | {score if score is not None else '-'}"
                           f"{' KEV' if f.get('in_kev') else ''}{' malware' if f.get('is_malware') else ''} "
                           f"| {', '.join(f.get('fixed_versions') or []) or '-'} |")
        out.append("")
    if report.get("notes"):
        out += [f"- {cell(n)}" for n in report["notes"]] + [""]
    if report["reasons"]:
        out += ["**Incomplete, so not clean:**", ""] + [f"- {cell(r)}" for r in report["reasons"]] + [""]
    return "\n".join(out)


def cell(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def sarif(report):
    rules, results = {}, []
    for f in report["findings"]:
        if report["kind"] == "workflows":
            rid = f.get("rule_id") or "omg-workflow"
            score = LEVEL_SCORES.get(str(f.get("severity", "")).lower())
            text = f"{f.get('title')}: {f.get('message')}"
            loc = {"artifactLocation": {"uri": f.get("path")},
                   "region": {"startLine": max(1, int(f.get("line") or 1))}}
            help_uri = f"{API}/docs/"
        else:
            rid = f.get("id") or "omg-advisory"
            score = score_of(f.get("severity"))
            fixed = ", ".join(f.get("fixed_versions") or []) or "no fix listed"
            text = (f"{f.get('ecosystem')} {f.get('package_name')} {f.get('queried_version')}: {rid}"
                    f" ({f.get('summary') or 'no summary'}); fixed in {fixed}")
            where = report.get("locations", {}).get(f.get("ecosystem"), report.get("location", "Cargo.lock"))
            loc = {"artifactLocation": {"uri": where}}
            help_uri = f.get("detail_url") or f"{API}/docs/"
        props = {"security-severity": str(score)} if score is not None else {}
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": (f.get("title") or f.get("summary") or rid)[:200]},
                               "helpUri": help_uri, "properties": props})
        level = "error" if f.get("is_malware") or f.get("in_kev") else "warning"
        results.append({"ruleId": rid, "level": level, "message": {"text": text},
                        "locations": [{"physicalLocation": loc}], "properties": props})
    invocation = {"executionSuccessful": not report["reasons"],
                  "toolExecutionNotifications": [{"level": "warning", "message": {"text": r}}
                                                 for r in report["reasons"]]}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "OMG Security", "informationUri": API,
                                          "rules": list(rules.values())}},
                      "invocations": [invocation], "results": results,
                      "properties": {"verdict": report["verdict"]}}]}


def emit(report, sarif_out, json_out):
    print(markdown(report))
    if sarif_out:
        with open(sarif_out, "w") as f:
            json.dump(sarif(report), f, indent=1)
    if json_out:
        with open(json_out, "w") as f:
            json.dump(report, f, indent=1)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"verdict={report['verdict']}\n")
    if os.environ.get("GITHUB_ACTIONS") and report["verdict"] != "clean":
        print(f"::warning title=OMG Security: {report['title']}::{report['verdict']}"
              f"{': ' + report['reasons'][0][:200] if report['reasons'] else ''}", file=sys.stderr)


# --- tests -------------------------------------------------------------------------------

def self_test():
    assert cvss3_score("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H") == 6.2
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H") == 9.9
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss3_score("CVSS:4.0/AV:N") is None and cvss3_score("CVSS:3.1/AV:X") is None
    assert score_of("HIGH") == 8.0 and score_of("") is None

    lock = '''version = 4
[[package]]
name = "cantainer"
version = "0.0.66"
[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "forked"
version = "0.1.0"
source = "git+https://example.com/forked#abc"
'''
    found, other = cargo_packages(lock)
    assert found == [{"ecosystem": "crates.io", "name": "serde", "version": "1.0.228"}], found
    assert other == ["forked 0.1.0 (git source)"], other
    sha = "2d4ad799442f4592db8ad53b179bfb33db8c69ac"
    req = ("click==8.5.1 \\\n    --hash=sha256:aa\n# via x\nJinja2[i18n]==3.1.6\n"
           f"mike @ git+https://github.com/squidfunk/mike.git@{sha}\nloose>=1\n")
    found, other, pins = python_packages(req)
    assert [p["name"] for p in found] == ["click", "jinja2"], found
    assert pins == [{"name": "mike", "repo": "https://github.com/squidfunk/mike.git", "commit": sha}], pins
    assert other and other[0].startswith("loose"), other
    sbom = {"components": [{"name": "serde", "version": "1", "purl": "pkg:cargo/serde@1"},
                           {"name": "node", "version": "24", "purl": "pkg:generic/node@24",
                            "components": [{"name": "x", "purl": "pkg:npm/%40a/x@2"}]}]}
    found, other = sbom_packages(sbom)
    assert found == [{"ecosystem": "crates.io", "name": "serde", "version": "1"},
                     {"ecosystem": "npm", "name": "@a/x", "version": "2"}], found
    assert len(other) == 1 and "generic" in other[0], other
    # A can's SBOM: Debian packages by source and release, files by their package, one ask each.
    can = {"components": [
        {"name": "libc6", "version": "2.41-12+deb13u6",
         "purl": "pkg:deb/debian/libc6@2.41-12+deb13u6?arch=arm64&distro=debian-trixie",
         "properties": [{"name": "cantainer:source-package", "value": "glibc"},
                        {"name": "cantainer:source-version", "value": "2.41-12+deb13u6"}]},
        {"name": "libc-bin", "version": "2.41-12+deb13u6",
         "purl": "pkg:deb/debian/libc-bin@2.41-12+deb13u6?arch=arm64&distro=debian-13",
         "properties": [{"name": "cantainer:source-package", "value": "glibc"},
                        {"name": "cantainer:source-version", "value": "2.41-12+deb13u6"}]},
        {"name": "zlib1g", "version": "1:1.3.dfsg-3+b1", "purl": "pkg:deb/debian/zlib1g@1:1.3.dfsg-3+b1?distro=debian-trixie",
         "externalReferences": [{"url": "https://snapshot.debian.org/x/zlib_1.3.dfsg-3.dsc"}]},
        {"name": "old", "version": "1", "purl": "pkg:deb/debian/old@1?distro=debian-hamm"},
        {"name": "lib/ld-linux-aarch64.so.1", "version": None,
         "properties": [{"name": "cantainer:package", "value": "pkg:deb/debian/libc6@2.41"}]},
        {"name": "node", "version": "24.1.0", "purl": "pkg:generic/node@24.1.0"},
        {"name": "model", "purl": "pkg:generic/model?checksum=sha256:aa"}]}
    found, other = sbom_packages(can)
    assert found == [{"ecosystem": "Debian:13", "name": "glibc", "version": "2.41-12+deb13u6"},
                     {"ecosystem": "Debian:13", "name": "zlib", "version": "1:1.3.dfsg-3"},
                     {"ecosystem": "Debian", "name": "old", "version": "1"}], found
    assert [o.split(" ")[0] for o in other] == ["node", "model"], other

    good = {"x-omg-audit-partial": "false", "x-omg-match-scope": "exact_version",
            "x-omg-result-limit-reached": "false"}
    one = [{"ecosystem": "crates.io", "name": "time", "version": "0.1.43"}]
    finding = {"id": "RUSTSEC-2020-0071", "ecosystem": "crates.io", "package_name": "time",
               "queried_version": "0.1.43", "severity": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
               "fixed_versions": ["0.2.0"], "summary": "segfault", "in_kev": False, "is_malware": False}

    def answering(headers, body):
        return lambda path, b: (headers, body)

    clean = packages_report("t", one, [], answering(good, {"queried": 1, "findings": []}))
    assert clean["verdict"] == "clean" and not clean["reasons"], clean
    s = sarif(clean)["runs"][0]
    assert s["invocations"][0]["executionSuccessful"] is True and s["results"] == []
    found = packages_report("t", one, [], answering(good, {"queried": 1, "findings": [finding]}))
    assert found["verdict"] == "findings", found
    r = sarif(found)["runs"][0]["results"][0]
    assert r["ruleId"] == "RUSTSEC-2020-0071" and r["properties"]["security-severity"] == "6.2", r
    found["locations"] = {"crates.io": "Cargo.lock"}
    assert sarif(found)["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"]["uri"] == "Cargo.lock"

    # The false clean: a distribution without its release ("Debian") comes back with no
    # findings and HTTP 200; such an ecosystem makes the scan incomplete, never clean.
    bare = [{"ecosystem": "Debian", "name": "glibc", "version": "2.41-12"}]
    rep = packages_report("t", bare, [], answering(good, {"queried": 1, "findings": []}))
    assert rep["verdict"] == "incomplete" and any("Debian" in x for x in rep["reasons"]), rep
    s = sarif(rep)["runs"][0]
    assert s["invocations"][0]["executionSuccessful"] is False
    assert s["invocations"][0]["toolExecutionNotifications"], s
    named = [{"ecosystem": "Debian:13", "name": "glibc", "version": "2.41-12"}]
    assert packages_report("t", named, [], answering(good, {"queried": 1}))["verdict"] == "clean"
    # OMG's lowercase echoes are asked about as OSV spells the ecosystem, once.
    asked = []
    echo = {"aliases": [], "package_name": "time", "queried_version": "0.1.43"}
    mixed = {"queried": 1, "findings": [], "scoped_advisories": [
        dict(echo, ecosystem="debian:13", id="A"), dict(echo, ecosystem="Debian:13", id="B")]}
    rep = packages_report("t", one, [], answering(good, mixed), osv=lambda q: (asked.append(q), [set()])[1])
    assert asked == [[{"ecosystem": "Debian:13", "name": "time", "version": "0.1.43"}]], asked
    assert rep["verdict"] == "clean", rep
    assert canonical("pypi") == "PyPI" and canonical("crates.io") == "crates.io" and canonical("Go") == "Go"
    # A partial audit is OMG's behaviour sampling: a note, the advisory lookup still counts.
    partial = dict(good, **{"x-omg-audit-partial": "true"})
    sampled = {"queried": 1, "findings": [], "behavior": [
        {"package_index": 0, "report": {"status": "unavailable"}}]}
    rep = packages_report("t", one, [], answering(partial, sampled))
    assert rep["verdict"] == "clean" and "behaviour analysis" in rep["notes"][0] and "time" in rep["notes"][0], rep
    # Git pins are looked up by commit in OSV.
    pin = [{"name": "mike", "repo": "r", "commit": sha}]
    rep = packages_report("t", one, [], answering(good, {"queried": 1}), pins=pin, commit=lambda p: [])
    assert rep["verdict"] == "clean" and "looked up by commit" in rep["notes"][-1], rep
    rep = packages_report("t", one, [], answering(good, {"queried": 1}), pins=pin,
                          commit=lambda p: [{"id": "GHSA-x", "summary": "bad"}])
    assert rep["verdict"] == "findings" and rep["findings"][0]["package_name"] == "mike", rep

    def commit_down(p):
        raise Incomplete("OSV didn't answer for mike's commit")
    rep = packages_report("t", one, [], answering(good, {"queried": 1}), pins=pin, commit=commit_down)
    assert rep["verdict"] == "incomplete", rep
    # Advisories OMG couldn't resolve are settled by OSV for the exact version.
    unresolved = {"id": "PYSEC-1", "aliases": ["CVE-1"], "ecosystem": "crates.io",
                  "package_name": "time", "queried_version": "0.1.43"}
    body = {"queried": 1, "findings": [], "scoped_advisories": [unresolved]}
    cleared = packages_report("t", one, [], answering(good, body), osv=lambda q: [set()])
    assert cleared["verdict"] == "clean" and "1 don't affect" in cleared["notes"][0], cleared
    hit = packages_report("t", one, [], answering(good, body), osv=lambda q: [{"CVE-1"}])
    assert hit["verdict"] == "findings" and hit["findings"][0]["settled_by"] == "OSV", hit

    def osv_down(q):
        raise Incomplete("OSV didn't answer")
    left = packages_report("t", one, [], answering(good, body), osv=osv_down)
    assert left["verdict"] == "incomplete" and any("couldn't be resolved" in r for r in left["reasons"]), left

    # A partial audit OMG calls retryable is asked again; still partial, it's incomplete.
    calls = []
    retry_body = {"queried": 1, "findings": [], "policy_evaluation": {"verdict": {"retryable": True}},
                  "scoped_advisories": [unresolved]}

    def flaky(path, b):
        calls.append(path)
        return (partial if len(calls) == 1 else good), (retry_body if len(calls) == 1 else {"queried": 1})
    assert packages_report("t", one, [], flaky, sleep=lambda s: None)["verdict"] == "clean"
    assert len(calls) == 2, calls
    calls.clear()
    stuck = packages_report("t", one, [], lambda p, b: (calls.append(p), (partial, retry_body))[1],
                            sleep=lambda s: None, osv=osv_down)
    assert stuck["verdict"] == "incomplete" and len(calls) == 1 + PARTIAL_RETRIES, (stuck, calls)
    covered = packages_report("t", one, [], answering(good, {"queried": 1}), covered=["@x/y"])
    assert covered["verdict"] == "clean" and "covered by Cargo.lock" in covered["notes"][0]
    inexact = packages_report("t", one, [], answering(dict(good, **{"x-omg-match-scope": "name"}),
                                                       {"queried": 1, "findings": []}))
    assert inexact["verdict"] == "incomplete", inexact
    assert packages_report("t", one, ["mike (git)"], answering(good, {"queried": 1}))["verdict"] == "incomplete"
    assert packages_report("t", [], [], answering(good, {}))["verdict"] == "incomplete"

    # HTTP: a 422 is incomplete; 429s are waited out (Retry-After) and then incomplete.
    class Fake:
        def __init__(self, codes):
            self.codes, self.calls = list(codes), 0

        def __call__(self, req, timeout):
            self.calls += 1
            code = self.codes.pop(0)
            if code == 200:
                class R:
                    headers = {"X-OMG-Audit-Partial": "false"}
                    def __enter__(s): return s
                    def __exit__(s, *a): return False
                    def read(s, *a): return b'{"queried": 1}'
                return R()
            raise urllib.error.HTTPError(req.full_url, code, "x", {"Retry-After": "7"},
                                         __import__("io").BytesIO(b'{"code": "incomplete_advisory_lookup"}'))

    waits = []
    try:
        http_post("/x", {}, sleep=waits.append, opener=Fake([422]))
        raise AssertionError("a 422 passed")
    except Incomplete as e:
        assert "422" in str(e) and "incomplete_advisory_lookup" in str(e), e
    fake = Fake([429, 429, 200])
    headers, body = http_post("/x", {}, sleep=waits.append, opener=fake)
    assert body == {"queried": 1} and waits == [7, 7] and fake.calls == 3, (waits, fake.calls)
    try:
        http_post("/x", {}, sleep=waits.append, opener=Fake([429] * (WAITS + 1)))
        raise AssertionError("endless 429s passed")
    except Incomplete as e:
        assert "429" in str(e), e
    assert retry_after("999") == MAX_WAIT and retry_after(None) == 60

    def failing(path, b):
        raise Incomplete("HTTP 503 from /api/v1/packages/audit")
    assert packages_report("t", one, [], failing)["verdict"] == "incomplete"

    # Workflows: findings, truncation, a file not scanned.
    wf = {"rule_id": "GHA-SCRIPT-INJECTION", "severity": "high", "path": ".github/workflows/a.yml",
          "line": 11, "title": "Untrusted expression", "message": "m"}
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    files = workflow_files(root)[:1]
    rep = workflows_report(root, files, answering({}, {"files_scanned": 1, "findings": [wf]}))
    assert rep["verdict"] == "findings", rep
    r = sarif(rep)["runs"][0]["results"][0]
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 11
    assert r["properties"]["security-severity"] == "8.0"
    rep = workflows_report(root, files, answering({}, {"files_scanned": 0, "findings": [], "truncated": True}))
    assert rep["verdict"] == "incomplete" and len(rep["reasons"]) == 2, rep
    assert "Incomplete, so not clean" in markdown(rep)
    # Published packages: the workspace's crates that are published, and every npm/PyPI package.
    # Only in cantainer: the copy in cans (ci/omg.py) has no workspace to read.
    if os.path.isdir(os.path.join(root, "crates")):
        names = {p["name"] for p in published_packages(root, "1.0.0")}
        assert {"cantainer", "@cantainer/canx", "@cantainer/canx-darwin-arm64", "canx"} <= names, names
    # Channel repositories: listed workflows and extra files read; a repository without workflows
    # (404) is fine; another error is a gap.
    def get(url):
        if url.endswith("setup-cant/contents/.github/workflows"):
            return json.dumps([{"name": "release.yml", "path": ".github/workflows/release.yml"}]).encode()
        if "/contents/" in url and "homebrew-tap" in url:
            raise urllib.error.HTTPError(url, 500, "x", {}, None)
        if "/contents/" in url:
            raise urllib.error.HTTPError(url, 404, "x", {}, None)
        return b"name: x\n"
    files, reasons = channel_files(get)
    assert [p for p, _ in files] == ["channels/setup-cant/action.yml", "channels/setup-cant/.github/workflows/release.yml"], files
    assert reasons == ["couldn't list cantainer/homebrew-tap's workflows: HTTP 500"], reasons
    rep = workflows_report(root, [], answering({}, {"files_scanned": 2, "findings": []}), contents=files)
    assert rep["verdict"] == "clean" and rep["asked"] == 2, rep
    print("omg.py: self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if not argv or argv[0] not in ("deps", "workflows", "sbom", "published", "channel-workflows"):
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[0], argv[1:]
    opts, rest = {"--root": ".", "--sarif": None, "--json": None, "--npm-version": None}, []
    while args:
        a = args.pop(0)
        if a in opts:
            if not args:
                print(f"omg.py: {a} needs a value", file=sys.stderr)
                return 2
            opts[a] = args.pop(0)
        else:
            rest.append(a)
    root = opts["--root"]
    if cmd == "deps":
        with open(os.path.join(root, "Cargo.lock"), encoding="utf-8") as f:
            packages, uncheckable = cargo_packages(f.read())
        pins = []
        for name in PYTHON_FILES:
            path = os.path.join(root, name)
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    p, u, g = python_packages(f.read())
                packages += p
                uncheckable += u
                pins += g
        packages += npm_packages(opts["--npm-version"] or last_release(root))
        report = packages_report("Dependencies (Cargo.lock, docs' Python, npm packages)", packages,
                                 uncheckable, covered=NPM_COVERED, pins=pins)
        report["location"] = "Cargo.lock"
        report["locations"] = {"crates.io": "Cargo.lock", "PyPI": "requirements-docs.txt",
                               "npm": "packaging/npm.sh"}
    elif cmd == "workflows":
        report = workflows_report(root, rest or workflow_files(root))
    elif cmd == "published":
        version = opts["--npm-version"] or last_release(root)
        report = packages_report(f"What the registries serve for {version} (crates.io, npm, PyPI)",
                                 published_packages(root, version), [])
        report["location"] = "Cargo.toml"
        report["locations"] = {"crates.io": "Cargo.toml", "npm": "packaging/npm.sh", "PyPI": "packaging/pypi-release.sh"}
    elif cmd == "channel-workflows":
        contents, unread = channel_files()
        report = workflows_report(root, [], contents=contents,
                                  title="Channel repositories (setup-cant, homebrew-tap, packages, nur-packages)")
        report["reasons"] = unread + report["reasons"]
        report["verdict"] = verdict(report["findings"], report["reasons"])
    else:
        if len(rest) != 1:
            print("omg.py sbom: one SBOM file", file=sys.stderr)
            return 2
        if not os.path.exists(rest[0]):
            # The release has none (releases before 0.0.67): a gap, never clean.
            report = packages_report(f"SBOM {os.path.basename(rest[0])}", [], [])
            report["reasons"] = [f"no SBOM to scan: {rest[0]} doesn't exist (releases before 0.0.67 have none)"]
            emit(report, opts["--sarif"], opts["--json"])
            return 0
        with open(rest[0], encoding="utf-8") as f:
            packages, uncheckable = sbom_packages(json.load(f))
        report = packages_report(f"SBOM {os.path.basename(rest[0])}", packages, uncheckable)
        report["location"] = os.path.basename(rest[0])
    emit(report, opts["--sarif"], opts["--json"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
