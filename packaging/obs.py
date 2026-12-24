#!/usr/bin/env python3
"""Publish a release on the openSUSE Build Service, and watch it build (design/OBS.md).

    obs.py fire VERSION COMMIT TARBALL [--older]
        start OBS's build of release VERSION, whose tag is COMMIT and whose OBS input
        (packaging/obs/sources.sh) is TARBALL: the package's live _service must equal
        packaging/obs/_service; the branch obs-release gets a commit holding exactly COMMIT's
        packaging/obs/ (the same git tree; subject VERSION), unless its tip already is that;
        then the source service runs until OBS has those files at VERSION and TARBALL byte
        for byte. A failed or silent service run is triggered again, up to 4 times, waiting
        longer each time. --older allows a version older than the branch's tip.
    obs.py sources VERSION FILE...         OBS's sources are VERSION, FILE... byte for byte (md5)
    obs.py watch [--timeout SECONDS]       wait for every repository/arch of the project to
                                           finish building the package; fails on any that doesn't
    obs.py --self-test

The project and package are home:arieradle:cantainer/cantainer (OBS_PROJECT, OBS_PACKAGE).
`fire` authenticates twice: to OBS with the package-scoped runservice token in
OBS_SERVICE_TOKEN, to GitHub with GH_TOKEN (contents: write, for obs-release in
GITHUB_REPOSITORY); both go in headers and are never printed. Everything else reads OBS's public
API anonymously. Every request is retried on network errors, timeouts, 429 and 5xx answers,
waiting 15 s, then 30, 60, 120 and 240. A summary goes to $GITHUB_STEP_SUMMARY when set. Python
standard library only.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

API = "https://api.opensuse.org"
PROJECT = os.environ.get("OBS_PROJECT", "home:arieradle:cantainer")
PACKAGE = os.environ.get("OBS_PACKAGE", "cantainer")
AGENT = "cantainer-release (https://github.com/cantainer/cantainer)"
GITHUB = "https://api.github.com"
BRANCH = "obs-release"
# Waits between attempts of one request (transient failures), and before each new run of the
# source service after one that failed or didn't come (the first run starts at once).
RETRY_DELAYS = (15, 30, 60, 120, 240)
SERVICE_DELAYS = (0, 60, 180, 420)
SERVICE_WAIT = 300
# A package's build states (OBS's buildstatus codes). Final: nothing more will happen to this
# build until its sources or dependencies change.
GOOD = {"succeeded"}
BAD = {"failed", "unresolvable", "broken"}
SKIPPED = {"disabled", "excluded", "locked"}
FINAL = GOOD | BAD | SKIPPED


class Failed(Exception):
    pass


class NotYet(Failed):
    """OBS's source service failed or hasn't delivered: another run may fix it."""


def transient(e):
    """A failure that a later attempt may not have: the network, a timeout, 429, a 5xx."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (408, 425, 429) or e.code >= 500
    return isinstance(e, (urllib.error.URLError, TimeoutError, ConnectionError))


def retrying(call, what, delays=RETRY_DELAYS, sleep=time.sleep, log=print):
    """call(), again after each of `delays` while it fails transiently."""
    for attempt, delay in enumerate((*delays, None), 1):
        try:
            return call()
        except Exception as e:
            if delay is None or not transient(e):
                raise
            log(f"obs: {what}: {e}; again in {delay}s (attempt {attempt + 1} of {len(delays) + 1})")
            sleep(delay)


def get(path, opener=urllib.request.urlopen, sleep=time.sleep):
    """The body of a public API path, or None on 404."""
    req = urllib.request.Request(API + path, headers={"User-Agent": AGENT})
    def call():
        with opener(req, timeout=60) as r:
            return r.read().decode("utf-8", "replace")
    try:
        return retrying(call, f"GET {path}", sleep=sleep)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def public(*parts):
    return "/public/" + "/".join(urllib.parse.quote(p, safe=":") for p in parts)


def normalized(xml):
    """A _service as its elements say it, comments and layout aside."""
    def walk(e):
        return (e.tag, tuple(sorted(e.attrib.items())), (e.text or "").strip(), tuple(walk(c) for c in e))
    return walk(ET.fromstring(xml))


def check_service(reference, fetch=get):
    live = fetch(public("source", PROJECT, PACKAGE, "_service"))
    if live is None:
        raise Failed(f"{PROJECT}/{PACKAGE} has no _service yet: upload packaging/obs/_service "
                     "to it once (design/OBS.md, one-time setup)")
    if normalized(live) != normalized(reference):
        raise Failed(f"{PROJECT}/{PACKAGE}'s _service differs from packaging/obs/_service; "
                     "make them equal before publishing")


def trigger(token, opener=urllib.request.urlopen, sleep=time.sleep):
    """POST /trigger/runservice. The token goes in a header, never in a URL or a log."""
    if not token:
        raise Failed("OBS_SERVICE_TOKEN is empty")
    q = urllib.parse.urlencode({"project": PROJECT, "package": PACKAGE})
    req = urllib.request.Request(f"{API}/trigger/runservice?{q}", data=b"", method="POST",
                                 headers={"User-Agent": AGENT, "Authorization": f"Token {token}"})
    def call():
        with opener(req, timeout=120) as r:
            return r.read().decode("utf-8", "replace")
    try:
        body = retrying(call, "the service trigger", sleep=sleep)
    except urllib.error.HTTPError as e:
        summary = re.search(r"<summary>(.*?)</summary>", e.read().decode("utf-8", "replace"), re.S)
        raise Failed(f"OBS refused the service trigger: HTTP {e.code}"
                     + (f": {summary.group(1).strip()}" if summary else "")) from None
    if 'code="ok"' not in body:
        raise Failed(f"OBS's answer to the trigger isn't ok: {body[:200]!r}")


# A file a server-side service made is listed as _service:SERVICE:NAME
# (_service:download_files:cantainer-0.0.52.tar.xz), and read with ?expand=1.
SERVICE_FILE = re.compile(r"_service:[A-Za-z0-9_]+:(.+)")


def files_of(fetch=get):
    """{name: md5} of the package's files as OBS stores them (services expanded), each under
    the name it was made with: _service:download_files:X is X."""
    xml = fetch(public("source", PROJECT, PACKAGE) + "?expand=1")
    if xml is None:
        return {}
    out = {}
    for e in ET.fromstring(xml).iter("entry"):
        m = SERVICE_FILE.fullmatch(e.get("name", ""))
        out[m.group(1) if m else e.get("name")] = e.get("md5")
    return out


def read_file(name, fetch=get):
    """A package file's text, by the name files_of gives it: the service's own file first."""
    for real in (f"_service:obs_scm:{name}", f"_service:download_files:{name}", name):
        text = fetch(public("source", PROJECT, PACKAGE, real) + "?expand=1")
        if text is not None:
            return text
    return ""


def obsinfo_of(files, fetch=get):
    """{"version": ..., "commit": ...} of obs_scm's .obsinfo, or {} when there's none."""
    names = [n for n in files if n.endswith(".obsinfo")]
    if len(names) != 1:
        return {}
    return dict(re.findall(r"^(\w+):\s*(\S+)\s*$", read_file(names[0], fetch), re.M))


def md5_of(path):
    h = hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def wait_sources(commit, version, expected, timeout=1800, fetch=get, sleep=time.sleep, now=time.monotonic):
    """Until OBS's sources are `version` (from obs-release's `commit`, unless None) and
    `expected` ({name: md5}) byte for byte. A service error or `timeout` raises NotYet;
    different bytes, Failed."""
    end = now() + timeout
    while True:
        try:
            files = files_of(fetch)
        except urllib.error.HTTPError as e:
            # OBS answers the expanded listing with an error while a service run is going.
            files = {}
            if now() >= end:
                raise NotYet(f"after {timeout}s OBS still can't list the package's sources: {e}") from None
            sleep(30)
            continue
        if "_service_error" in files:
            err = read_file("_service_error", fetch)
            raise NotYet(f"OBS's source service failed: {err.strip()[:500]}")
        info = obsinfo_of(files, fetch)
        if (commit is None or info.get("commit") == commit) and info.get("version") == version:
            wrong = [n for n, m in expected.items() if files.get(n) != m]
            if not wrong:
                return files
            if all(n in files for n in expected):
                raise Failed("OBS stores different bytes than the release for: " + ", ".join(sorted(wrong)))
        if now() >= end:
            raise NotYet(f"after {timeout}s OBS's sources are still not {version}"
                         + (f" from {commit[:12]}" if commit else "") + f" (obsinfo: {info or 'none'})")
        sleep(30)


def version_key(v):
    return tuple(int(x) for x in v.split("."))


def github(token, opener=urllib.request.urlopen, sleep=time.sleep):
    """call(method, path, body=None) -> the JSON answer of GitHub's REST API."""
    if not token:
        raise Failed("GH_TOKEN is empty")
    def call(method, path, body=None):
        req = urllib.request.Request(
            GITHUB + path, method=method, data=None if body is None else json.dumps(body).encode(),
            headers={"User-Agent": AGENT, "Authorization": f"Bearer {token}",
                     "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        def send():
            with opener(req, timeout=60) as r:
                return json.loads(r.read() or b"null")
        return retrying(lambda: send(), f"GitHub {method} {path}", sleep=sleep)
    return call


def branch(gh, repo, commit, version, obs_tree, older=False, log=print):
    """obs-release's tip as a commit holding only packaging/obs/ = `obs_tree` (the tag
    commit's own tree object, so the same bytes), subject `version`: the tip itself when it
    already is that, else a new commit on top. A version older than the tip's needs `older`.
    Pushed through GitHub's API, fast-forward only. The tree has no .github/, so the
    workflow token may move the branch (GitHub refuses it updates that change workflows)."""
    try:
        tip = gh("GET", f"/repos/{repo}/git/ref/heads/{BRANCH}")["object"]["sha"]
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        tip = None
    obs = gh("POST", f"/repos/{repo}/git/trees", {"tree": [{"path": "obs", "mode": "040000", "type": "tree", "sha": obs_tree}]})
    root = gh("POST", f"/repos/{repo}/git/trees", {"tree": [{"path": "packaging", "mode": "040000", "type": "tree", "sha": obs["sha"]}]})
    if tip:
        head = gh("GET", f"/repos/{repo}/git/commits/{tip}")
        tip_version = head["message"].split("\n", 1)[0].strip()
        if head["tree"]["sha"] == root["sha"] and tip_version == version:
            log(f"obs: {BRANCH} is already {version} ({tip})")
            return tip
        if re.fullmatch(r"\d+\.\d+\.\d+", tip_version) and version_key(version) < version_key(tip_version) and not older:
            raise Failed(f"{BRANCH} is at {tip_version}, newer than {version}; run obs.yml with older: true to go back")
    new = gh("POST", f"/repos/{repo}/git/commits", {
        "message": f"{version}\n\nThe OBS build descriptions of cantainer {version}: packaging/obs/ of its tag's\n"
                   f"commit {commit}, the same tree (design/OBS.md).\n",
        "tree": root["sha"], "parents": [tip] if tip else []})["sha"]
    if tip:
        gh("PATCH", f"/repos/{repo}/git/refs/heads/{BRANCH}", {"sha": new, "force": False})
    else:
        gh("POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{BRANCH}", "sha": new})
    log(f"obs: {BRANCH} is {version}: {new} (packaging/obs/ of {commit})")
    return new


def run_service(token, commit, version, expected, trigger=trigger, wait=wait_sources,
                delays=SERVICE_DELAYS, sleep=time.sleep, log=print):
    """Runs the source service until OBS has `version` from `commit` and `expected`: again,
    after each of `delays`, while a run fails or doesn't deliver within SERVICE_WAIT."""
    for attempt, delay in enumerate(delays, 1):
        if delay:
            log(f"obs: running the source service again in {delay}s (run {attempt} of {len(delays)})")
            sleep(delay)
        trigger(token)
        sleep(30)  # an earlier run's _service_error stays listed until this one has started
        try:
            return wait(commit, version, expected, timeout=SERVICE_WAIT)
        except NotYet as e:
            last = e
            log(f"obs: {e}")
    raise Failed(f"the source service didn't deliver {version} in {len(delays)} runs: {last}")


def fire(version, commit, tarball, older=False, reference="packaging/obs/_service",
         environ=os.environ, git=None, gh=None, service=run_service, check=check_service, log=print):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise Failed(f"{version!r} isn't a stable release version (X.Y.Z)")
    git = git or (lambda *a: subprocess.run(["git", *a], check=True, capture_output=True, text=True).stdout)
    spec = re.search(r"^Version:\s*(\S+)", git("show", f"{commit}:packaging/obs/cantainer.spec"), re.M)
    if not spec or spec.group(1) != version:
        raise Failed(f"cantainer.spec at {commit[:12]} says Version: {spec and spec.group(1)}, not {version}")
    obs_tree = git("rev-parse", f"{commit}:packaging/obs").strip()
    with open(reference, encoding="utf-8") as f:
        check(f.read())
    gh = gh or github(environ.get("GH_TOKEN", ""))
    head = branch(gh, environ["GITHUB_REPOSITORY"], commit, version, obs_tree, older, log=log)
    expected = {os.path.basename(tarball): md5_of(tarball)}
    files = service(environ.get("OBS_SERVICE_TOKEN", ""), head, version, expected)
    return head, files


def targets_of(fetch=get):
    """[(repository, arch)] the project builds for, from its meta."""
    meta = ET.fromstring(fetch(public("source", PROJECT, "_meta")))
    return [(r.get("name"), a.text) for r in meta.iter("repository") for a in r.iter("arch")]


def results_of(fetch=get):
    """{(repository, arch): (package state, repository state, dirty)}."""
    xml = fetch(public("build", PROJECT, "_result") + "?" + urllib.parse.urlencode({"package": PACKAGE}))
    out = {}
    for r in ET.fromstring(xml).iter("result"):
        st = r.find(f"status[@package='{PACKAGE}']")
        out[(r.get("repository"), r.get("arch"))] = (
            st.get("code") if st is not None else "unknown", r.get("state") or r.get("code"), r.get("dirty") == "true")
    return out


def log_tail(repo, arch, lines=60, fetch=get):
    text = fetch(public("build", PROJECT, repo, arch, PACKAGE, "_log") + "?nostream=1") or ""
    return "\n".join(text.rstrip().splitlines()[-lines:])


def watch(timeout=4 * 3600, fetch=get, sleep=time.sleep, now=time.monotonic, log=print):
    """Until every target is final and published, or `timeout`. Returns the table; raises
    listing every target that didn't succeed (each with its log tail) and every one still
    going at `timeout`. A failure doesn't stop the wait: the others are reported too."""
    targets = targets_of(fetch)
    end = now() + timeout
    while True:
        res = results_of(fetch)
        state = {t: res.get(t, ("unknown", "unknown", False)) for t in targets}
        final = all(s[0] in FINAL and not s[2] for s in state.values())
        done = final and all(s[1] == "published" for s in state.values())
        # Every target final, some failed: no need to wait for the others to be published.
        if done or (final and any(s[0] in BAD for s in state.values())) or now() >= end:
            break
        sleep(60)
    table = ["| Repository | Arch | Build | Repository state |", "|---|---|---|---|"]
    table += [f"| {r} | {a} | {s[0]} | {s[1]}{' (dirty)' if s[2] else ''} |" for (r, a), s in state.items()]
    if done and all(s[0] in GOOD for s in state.values()):
        return "\n".join(table)
    # Didn't build: a final state other than success (failed, unresolvable, broken, excluded...).
    # Unfinished: still building, or built but not yet published.
    failed = [t for t, s in state.items() if s[0] in FINAL - GOOD]
    unfinished = [t for t, s in state.items() if t not in failed and (s[0] not in FINAL or s[1] != "published" or s[2])]
    for repo, arch in failed:
        if state[(repo, arch)][0] in BAD:
            log(f"--- {repo}/{arch}: {state[(repo, arch)][0]}, the end of its log:\n{log_tail(repo, arch, fetch=fetch)}")
    name = lambda ts: ", ".join(f"{r}/{a} ({state[(r, a)][0]})" for r, a in ts)
    msg = []
    if failed:
        msg.append("didn't build: " + name(failed))
    if unfinished:
        msg.append(f"still going after {timeout}s: " + name(unfinished))
    raise Failed("; ".join(msg) + "\n" + "\n".join(table))


def self_test():
    meta = """<project name="home:arieradle:cantainer"><repository name="openSUSE_Tumbleweed">
      <path project="openSUSE:Factory" repository="snapshot"/><arch>x86_64</arch></repository>
      <repository name="Fedora_44"><arch>aarch64</arch><arch>x86_64</arch></repository></project>"""
    def result(codes, state="published", dirty=False):
        rs = "".join(f'<result project="p" repository="{r}" arch="{a}" code="{state}" state="{state}"'
                     f'{" dirty=\"true\"" if dirty else ""}><status package="cantainer" code="{c}"/>'
                     f'<status package="other" code="failed"/></result>' for (r, a), c in codes.items())
        return f'<resultlist state="x">{rs}</resultlist>'
    T = [("openSUSE_Tumbleweed", "x86_64"), ("Fedora_44", "aarch64"), ("Fedora_44", "x86_64")]

    def fetcher(pages):
        def fetch(path):
            for k, v in pages.items():
                if path.startswith(k):
                    return v.pop(0) if isinstance(v, list) else v
            return None
        return fetch

    clock = [0]
    tick = lambda s: clock.__setitem__(0, clock[0] + s)
    now = lambda: clock[0]
    # Builds that go from building to published succeed; another package's failure is ignored.
    f = fetcher({"/public/source/home:arieradle:cantainer/_meta": meta,
                 "/public/build/home:arieradle:cantainer/_result": [
                     result({T[0]: "building", T[1]: "scheduled", T[2]: "succeeded"}, "building"),
                     result(dict.fromkeys(T, "succeeded"), dirty=True),
                     result(dict.fromkeys(T, "succeeded"))]})
    table = watch(fetch=f, sleep=tick, now=now, log=lambda s: None)
    assert table.count("| succeeded | published |") == 3, table
    # A failure doesn't stop the wait: the others build on, and every failure is reported
    # with its log.
    logged = []
    clock[0] = 0
    f = fetcher({"/public/source/home:arieradle:cantainer/_meta": meta,
                 "/public/build/home:arieradle:cantainer/_result": [
                     result({T[0]: "succeeded", T[1]: "failed", T[2]: "building"}, "building"),
                     result({T[0]: "succeeded", T[1]: "failed", T[2]: "unresolvable"})],
                 "/public/build/home:arieradle:cantainer/Fedora_44/aarch64/cantainer/_log": "a\nerror: linker cc not found\n",
                 "/public/build/home:arieradle:cantainer/Fedora_44/x86_64/cantainer/_log": "nothing provides rust\n"})
    try:
        watch(fetch=f, sleep=tick, now=now, log=logged.append)
    except Failed as e:
        assert "didn't build: Fedora_44/aarch64 (failed), Fedora_44/x86_64 (unresolvable)" in str(e), e
        assert "still going" not in str(e) and clock[0] == 60, (e, clock)
        assert "linker cc not found" in logged[0] and "nothing provides rust" in logged[1], logged
    else:
        raise AssertionError("a failed build passed")
    # A target missing from the results, or still building at the timeout, fails as unfinished.
    clock[0] = 0
    f = fetcher({"/public/source/home:arieradle:cantainer/_meta": meta,
                 "/public/build/home:arieradle:cantainer/_result": result({T[0]: "succeeded", T[2]: "building"}, "building")})
    try:
        watch(timeout=120, fetch=f, sleep=tick, now=now, log=lambda s: None)
    except Failed as e:
        # Built but not yet published counts as going too.
        assert "still going after 120s: openSUSE_Tumbleweed/x86_64 (succeeded), Fedora_44/aarch64 (unknown), Fedora_44/x86_64 (building)" in str(e), e
    else:
        raise AssertionError("an unfinished build passed")
    # Excluded counts as not built.
    f = fetcher({"/public/source/home:arieradle:cantainer/_meta": meta,
                 "/public/build/home:arieradle:cantainer/_result": result({T[0]: "succeeded", T[1]: "excluded", T[2]: "succeeded"})})
    try:
        watch(fetch=f, sleep=tick, now=now, log=lambda s: None)
    except Failed as e:
        assert "Fedora_44/aarch64 (excluded)" in str(e), e
    else:
        raise AssertionError("an excluded target passed")

    # Sources: wait for the commit, then compare bytes; a service error fails at once.
    listing = lambda files: "<directory>" + "".join(f'<entry name="{n}" md5="{m}"/>' for n, m in files.items()) + "</directory>"
    good = {"cantainer.spec": "s", "cantainer-spec.obsinfo": "i", "cantainer-1.0.0.tar.zst": "aa", "cantainer-1.0.0-vendor.tar.zst": "bb"}
    want = {"cantainer-1.0.0.tar.zst": "aa", "cantainer-1.0.0-vendor.tar.zst": "bb"}
    info = lambda c: f"name: cantainer-spec\nversion: 1.0.0\nmtime: 1\ncommit: {c}\n"
    f = fetcher({"/public/source/home:arieradle:cantainer/cantainer?expand=1": [listing({"x.obsinfo": "o"}), listing(good)],
                 "/public/source/home:arieradle:cantainer/cantainer/x.obsinfo": info("old"),
                 "/public/source/home:arieradle:cantainer/cantainer/cantainer-spec.obsinfo": info("abc")})
    clock[0] = 0
    assert wait_sources("abc", "1.0.0", want, fetch=f, sleep=tick, now=now) == good
    # As OBS lists a server-side service's files: _service:SERVICE:NAME, read with ?expand=1.
    real = {"_service": "x", "_service:obs_scm:cantainer-spec.obsinfo": "i", "_service:obs_scm:cantainer.spec": "s",
            "_service:download_files:cantainer-1.0.0.tar.zst": "aa", "_service:download_files:cantainer-1.0.0-vendor.tar.zst": "bb"}
    f = fetcher({"/public/source/home:arieradle:cantainer/cantainer?expand=1": listing(real),
                 "/public/source/home:arieradle:cantainer/cantainer/_service:obs_scm:cantainer-spec.obsinfo?expand=1": info("abc")})
    clock[0] = 0
    got = wait_sources("abc", "1.0.0", want, fetch=f, sleep=tick, now=now)
    assert got["cantainer-1.0.0.tar.zst"] == "aa" and "cantainer-spec.obsinfo" in got, got
    # Without a commit (obs-watch.yml): the version and the bytes only.
    f = fetcher({"/public/source/home:arieradle:cantainer/cantainer?expand=1": listing(good),
                 "/public/source/home:arieradle:cantainer/cantainer/cantainer-spec.obsinfo": info("any")})
    assert wait_sources(None, "1.0.0", want, fetch=f, sleep=tick, now=now) == good
    f = fetcher({"/public/source/home:arieradle:cantainer/cantainer?expand=1": listing(dict(good, **{"cantainer-1.0.0.tar.zst": "zz"})),
                 "/public/source/home:arieradle:cantainer/cantainer/cantainer-spec.obsinfo": info("abc")})
    try:
        wait_sources("abc", "1.0.0", want, fetch=f, sleep=tick, now=now)
    except Failed as e:
        assert "different bytes than the release for: cantainer-1.0.0.tar.zst" in str(e), e
    else:
        raise AssertionError("different bytes passed")
    f = fetcher({"/public/source/home:arieradle:cantainer/cantainer?expand=1": listing({"_service_error": "e"}),
                 "/public/source/home:arieradle:cantainer/cantainer/_service_error": "download_files: 404 Not Found\n"})
    try:
        wait_sources("abc", "1.0.0", want, fetch=f, sleep=tick, now=now)
    except NotYet as e:
        assert "source service failed: download_files: 404" in str(e), e
    else:
        raise AssertionError("a service error passed")
    f = fetcher({"/public/source/home:arieradle:cantainer/cantainer?expand=1": listing(good),
                 "/public/source/home:arieradle:cantainer/cantainer/cantainer-spec.obsinfo": info("other")})
    clock[0] = 0
    try:
        wait_sources("abc", "1.0.0", want, timeout=90, fetch=f, sleep=tick, now=now)
    except NotYet as e:
        assert "still not 1.0.0 from abc" in str(e) and "other" in str(e), e
    else:
        raise AssertionError("another commit passed")

    # The live _service must equal the reference, whatever its layout and comments.
    ref = '<!-- x --><services><service name="obs_scm"><param name="revision">obs-release</param></service></services>'
    check_service(ref, fetch=fetcher({"/public/source/": '<services>\n  <service name="obs_scm">\n    <param name="revision">obs-release</param>\n  </service>\n</services>'}))
    for live, want_msg in [(None, "has no _service yet"),
                           ('<services><service name="obs_scm"><param name="revision">main</param></service></services>', "differs")]:
        try:
            check_service(ref, fetch=fetcher({"/public/source/": live}))
        except Failed as e:
            assert want_msg in str(e), e
        else:
            raise AssertionError(live)

    # The trigger: the token in a header only; OBS's refusal and an empty token are errors.
    class Resp:
        def __init__(self, body):
            self.body = body
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def read(self):
            return self.body
    sent = []
    def ok(req, timeout):
        sent.append(req)
        return Resp(b'<status code="ok"><summary>Ok</summary></status>')
    trigger("s3cret", opener=ok)
    assert sent[0].get_header("Authorization") == "Token s3cret" and "s3cret" not in sent[0].full_url
    assert sent[0].full_url.endswith("/trigger/runservice?project=home%3Aarieradle%3Acantainer&package=cantainer")
    def refused(req, timeout):
        import io
        raise urllib.error.HTTPError(req.full_url, 403, "x", {}, io.BytesIO(b'<status code="permission_denied"><summary>no permission for package</summary></status>'))
    for token, opener, want_msg in [("", ok, "empty"), ("t", refused, "HTTP 403: no permission for package")]:
        try:
            trigger(token, opener=opener)
        except Failed as e:
            assert want_msg in str(e) and "s3cret" not in str(e), e
        else:
            raise AssertionError(want_msg)
    # Retries: transient failures again with growing waits; others, and the last, raised.
    import io
    waits = []
    calls = iter([urllib.error.URLError("reset"), urllib.error.HTTPError("u", 502, "x", {}, io.BytesIO()), "done"])
    def flaky():
        c = next(calls)
        if isinstance(c, Exception):
            raise c
        return c
    assert retrying(flaky, "t", sleep=waits.append, log=lambda s: None) == "done" and waits == [15, 30], waits
    for e, n in [(urllib.error.HTTPError("u", 403, "x", {}, io.BytesIO()), 0), (TimeoutError("slow"), 5)]:
        waits = []
        def fail(e=e):
            raise e
        try:
            retrying(fail, "t", sleep=waits.append, log=lambda s: None)
        except type(e):
            assert len(waits) == n and waits[-1:] == ([240] if n else []), waits
        else:
            raise AssertionError(e)
    # get(): a 503 is retried, a 404 is None.
    answers = [urllib.error.HTTPError("u", 503, "x", {}, io.BytesIO()), Resp(b"body")]
    def opener(req, timeout):
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a
    assert get("/p", opener=opener, sleep=lambda s: None) == "body"
    def missing(req, timeout):
        raise urllib.error.HTTPError("u", 404, "x", {}, io.BytesIO())
    assert get("/p", opener=missing, sleep=lambda s: None) is None

    # The branch: a new commit of packaging/obs/ on top, fast-forward; the same tip again is a
    # no-op; an older version needs older=True.
    class FakeGitHub:
        def __init__(self, tip=None, tip_msg="", tip_tree=""):
            self.calls, self.tip, self.tip_msg, self.tip_tree = [], tip, tip_msg, tip_tree
        def __call__(self, method, path, body=None):
            self.calls.append((method, path, body))
            if method == "GET" and path.endswith("/git/ref/heads/obs-release"):
                if not self.tip:
                    raise urllib.error.HTTPError("u", 404, "x", {}, io.BytesIO())
                return {"object": {"sha": self.tip}}
            if method == "GET" and "/git/commits/" in path:
                return {"message": self.tip_msg, "tree": {"sha": self.tip_tree}}
            if path.endswith("/git/trees"):
                return {"sha": "root" if body["tree"][0]["path"] == "packaging" else "obs-" + body["tree"][0]["sha"]}
            if path.endswith("/git/commits"):
                return {"sha": "new"}
            return {}
    quiet = lambda s: None
    gh = FakeGitHub()
    assert branch(gh, "o/r", "tagc", "1.0.0", "t1", log=quiet) == "new"
    assert gh.calls[-1] == ("POST", "/repos/o/r/git/refs", {"ref": "refs/heads/obs-release", "sha": "new"}), gh.calls
    commit = [c for c in gh.calls if c[1].endswith("/git/commits")][0][2]
    assert commit["parents"] == [] and commit["tree"] == "root" and commit["message"].startswith("1.0.0\n\n") and "tagc" in commit["message"]
    assert ("POST", "/repos/o/r/git/trees", {"tree": [{"path": "obs", "mode": "040000", "type": "tree", "sha": "t1"}]}) in gh.calls
    gh = FakeGitHub("old", "0.9.0\n\nx", "other")
    assert branch(gh, "o/r", "tagc", "1.0.0", "t1", log=quiet) == "new"
    assert gh.calls[-1] == ("PATCH", "/repos/o/r/git/refs/heads/obs-release", {"sha": "new", "force": False})
    assert [c for c in gh.calls if c[1].endswith("/git/commits")][0][2]["parents"] == ["old"]
    gh = FakeGitHub("same", "1.0.0\n\nx", "root")
    assert branch(gh, "o/r", "tagc", "1.0.0", "t1", log=quiet) == "same"
    assert not [c for c in gh.calls if c[0] in ("PATCH",) or c[1].endswith("/git/commits")], gh.calls
    gh = FakeGitHub("tip", "1.2.0\n\nx", "other")
    try:
        branch(gh, "o/r", "tagc", "1.0.0", "t1", log=quiet)
    except Failed as e:
        assert "newer than 1.0.0" in str(e), e
    else:
        raise AssertionError("moved back without older")
    assert branch(FakeGitHub("tip", "1.2.0\n\nx", "other"), "o/r", "tagc", "1.0.0", "t1", older=True, log=quiet) == "new"

    # The service: run again with growing waits while it fails or doesn't deliver.
    runs, waits = [], []
    outcomes = [NotYet("service failed"), NotYet("not yet"), {"f": "m"}]
    def wait(commit, version, expected, timeout):
        o = outcomes.pop(0)
        if isinstance(o, Exception):
            raise o
        return o
    assert run_service("tok", "c", "1.0.0", {}, trigger=runs.append, wait=wait, sleep=waits.append, log=quiet) == {"f": "m"}
    assert runs == ["tok"] * 3 and waits == [30, 60, 30, 180, 30], waits
    def never(*a, **k):
        raise NotYet("nothing")
    try:
        run_service("tok", "c", "1.0.0", {}, trigger=lambda t: None, wait=never, sleep=lambda s: None, log=quiet)
    except Failed as e:
        assert not isinstance(e, NotYet) and "in 4 runs: nothing" in str(e), e
    else:
        raise AssertionError("never delivered, passed")
    def mismatch(*a, **k):
        raise Failed("different bytes")
    try:
        run_service("tok", "c", "1.0.0", {}, trigger=lambda t: None, wait=mismatch, sleep=lambda s: None, log=quiet)
    except Failed as e:
        assert str(e) == "different bytes", e

    # fire(): the version, the spec at the commit, the live _service, then branch and service.
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        tar, ref = os.path.join(d, "cantainer-1.0.0.tar.xz"), os.path.join(d, "_service")
        with open(tar, "wb") as f:
            f.write(b"tarball")
        with open(ref, "w") as f:
            f.write("<services/>")
        def git(*a):
            return {"show": "Name: cantainer\nVersion: 1.0.0\n", "rev-parse": "t1\n"}[a[0]]
        env = {"GITHUB_REPOSITORY": "o/r", "OBS_SERVICE_TOKEN": "tok"}
        got = []
        head, files = fire("1.0.0", "tagc", tar, reference=ref, environ=env, git=git, gh=FakeGitHub(),
                           service=lambda *a: got.append(a) or {"cantainer-1.0.0.tar.xz": "m"},
                           check=lambda live: got.append(live), log=quiet)
        assert head == "new" and got[0] == "<services/>" and got[1] == ("tok", "new", "1.0.0", {"cantainer-1.0.0.tar.xz": md5_of(tar)}), got
        for version, g, want_msg in [("1.0", git, "isn't a stable release"), ("1.0.0-rc.1", git, "isn't a stable release"),
                                     ("1.0.1", git, "says Version: 1.0.0, not 1.0.1")]:
            try:
                fire(version, "tagc", tar, reference=ref, environ=env, git=g, gh=FakeGitHub(),
                     service=lambda *a: {}, check=lambda live: None, log=quiet)
            except Failed as e:
                assert want_msg in str(e), e
            else:
                raise AssertionError(version)
    print("obs.py: self-test passed")


def summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")


def main():
    args = sys.argv[1:]
    try:
        if args == ["--self-test"]:
            self_test()
        elif args[:1] == ["fire"] and (len(args) == 4 or (len(args) == 5 and args[4] == "--older")):
            version, commit, tarball = args[1:4]
            head, files = fire(version, commit, tarball, older=len(args) == 5)
            name = os.path.basename(tarball)
            print(f"obs: OBS has {version} ({BRANCH} {head}, packaging/obs/ of {commit}); {name} {files[name]}")
            summary(f"OBS sources: `{version}` from `{BRANCH}` {head} (packaging/obs/ of `{commit}`), "
                    f"`{name}` byte for byte")
        elif len(args) >= 3 and args[0] == "sources":
            version, paths = args[1], args[2:]
            expected = {os.path.basename(p): md5_of(p) for p in paths}
            files = wait_sources(None, version, expected)
            print(f"obs: sources are {version}; " + ", ".join(f"{n} {files[n]}" for n in sorted(expected)))
            summary(f"OBS sources: `{version}`, " + ", ".join(f"`{n}`" for n in sorted(expected)) + " byte for byte")
        elif args[:1] == ["watch"] and len(args) in (1, 3) and (len(args) == 1 or args[1] == "--timeout"):
            table = watch(timeout=int(args[2]) if len(args) == 3 else 4 * 3600)
            print(table)
            summary(f"### OBS builds of {PROJECT}/{PACKAGE}\n\n{table}")
        else:
            sys.exit(__doc__.split("\n\n")[1])
    except (Failed, urllib.error.URLError, TimeoutError, ConnectionError) as e:
        print(f"obs: {e}", file=sys.stderr)
        summary(f"### OBS: failed\n\n{e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
