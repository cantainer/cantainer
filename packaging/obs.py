#!/usr/bin/env python3
"""Publish a release on the openSUSE Build Service, and watch it build (design/OBS.md).

    obs.py service REFERENCE_SERVICE      the package's live _service equals REFERENCE_SERVICE
    obs.py trigger                        run the package's source service (OBS_SERVICE_TOKEN)
    obs.py sources COMMIT VERSION FILE...  wait until OBS fetched the spec from COMMIT at VERSION
                                          and stores FILE... byte for byte (by md5)
    obs.py watch [--timeout SECONDS]      wait for every repository/arch of the project to finish
                                          building the package; fails on any that doesn't succeed
    obs.py --self-test

The project and package are home:arieradle:cantainer/cantainer (OBS_PROJECT, OBS_PACKAGE).
Only `trigger` authenticates: with the package-scoped runservice token in OBS_SERVICE_TOKEN,
sent as a header and never printed. Everything else reads OBS's public API anonymously. A
summary goes to $GITHUB_STEP_SUMMARY when set. Python standard library only.
"""

import hashlib
import os
import re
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
# A package's build states (OBS's buildstatus codes). Final: nothing more will happen to this
# build until its sources or dependencies change.
GOOD = {"succeeded"}
BAD = {"failed", "unresolvable", "broken"}
SKIPPED = {"disabled", "excluded", "locked"}
FINAL = GOOD | BAD | SKIPPED


class Failed(Exception):
    pass


def get(path, opener=urllib.request.urlopen):
    """The body of a public API path, or None on 404."""
    req = urllib.request.Request(API + path, headers={"User-Agent": AGENT})
    try:
        with opener(req, timeout=60) as r:
            return r.read().decode("utf-8", "replace")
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


def trigger(token, opener=urllib.request.urlopen):
    """POST /trigger/runservice. The token goes in a header, never in a URL or a log."""
    if not token:
        raise Failed("OBS_SERVICE_TOKEN is empty")
    q = urllib.parse.urlencode({"project": PROJECT, "package": PACKAGE})
    req = urllib.request.Request(f"{API}/trigger/runservice?{q}", data=b"", method="POST",
                                 headers={"User-Agent": AGENT, "Authorization": f"Token {token}"})
    try:
        with opener(req, timeout=120) as r:
            body = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        summary = re.search(r"<summary>(.*?)</summary>", e.read().decode("utf-8", "replace"), re.S)
        raise Failed(f"OBS refused the service trigger: HTTP {e.code}"
                     + (f": {summary.group(1).strip()}" if summary else "")) from None
    if 'code="ok"' not in body:
        raise Failed(f"OBS's answer to the trigger isn't ok: {body[:200]!r}")


def files_of(fetch=get):
    """{name: md5} of the package's files as OBS stores them (services expanded)."""
    xml = fetch(public("source", PROJECT, PACKAGE) + "?expand=1")
    if xml is None:
        return {}
    return {e.get("name"): e.get("md5") for e in ET.fromstring(xml).iter("entry")}


def obsinfo_of(files, fetch=get):
    """{"version": ..., "commit": ...} of obs_scm's .obsinfo, or {} when there's none."""
    names = [n for n in files if n.endswith(".obsinfo")]
    if len(names) != 1:
        return {}
    text = fetch(public("source", PROJECT, PACKAGE, names[0])) or ""
    return dict(re.findall(r"^(\w+):\s*(\S+)\s*$", text, re.M))


def md5_of(path):
    h = hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def wait_sources(commit, version, expected, timeout=1800, fetch=get, sleep=time.sleep, now=time.monotonic):
    """Until OBS's sources are the spec from `commit` at `version` and `expected` ({name:
    md5}) byte for byte. Fails at once on a service error, at `timeout` otherwise."""
    end = now() + timeout
    while True:
        files = files_of(fetch)
        if "_service_error" in files:
            err = fetch(public("source", PROJECT, PACKAGE, "_service_error")) or ""
            raise Failed(f"OBS's source service failed: {err.strip()[:500]}")
        info = obsinfo_of(files, fetch)
        if info.get("commit") == commit and info.get("version") == version:
            wrong = [n for n, m in expected.items() if files.get(n) != m]
            if not wrong:
                return files
            if all(n in files for n in expected):
                raise Failed("OBS stores different bytes than the release for: " + ", ".join(sorted(wrong)))
        if now() >= end:
            raise Failed(f"after {timeout}s OBS's sources are still not {version} from {commit[:12]} "
                         f"(obsinfo: {info or 'none'})")
        sleep(30)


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
    """Until every target is final and published. Returns the table; raises on any target
    that didn't succeed (with its log tail) or that's still going at `timeout`."""
    targets = targets_of(fetch)
    end = now() + timeout
    while True:
        res = results_of(fetch)
        state = {t: res.get(t, ("unknown", "unknown", False)) for t in targets}
        done = all(s[0] in FINAL and not s[2] and s[1] == "published" for s in state.values())
        if done or any(s[0] in BAD for s in state.values()) or now() >= end:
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
    if unfinished and not failed:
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
    # One failure stops the wait at once, with its log.
    logged = []
    f = fetcher({"/public/source/home:arieradle:cantainer/_meta": meta,
                 "/public/build/home:arieradle:cantainer/_result": result({T[0]: "succeeded", T[1]: "failed", T[2]: "building"}, "building"),
                 "/public/build/home:arieradle:cantainer/Fedora_44/aarch64/cantainer/_log": "a\nerror: linker cc not found\n"})
    try:
        watch(fetch=f, sleep=tick, now=now, log=logged.append)
    except Failed as e:
        assert "didn't build: Fedora_44/aarch64 (failed)" in str(e), e
        assert "linker cc not found" in logged[0], logged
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
    except Failed as e:
        assert "source service failed: download_files: 404" in str(e), e
    else:
        raise AssertionError("a service error passed")
    f = fetcher({"/public/source/home:arieradle:cantainer/cantainer?expand=1": listing(good),
                 "/public/source/home:arieradle:cantainer/cantainer/cantainer-spec.obsinfo": info("other")})
    clock[0] = 0
    try:
        wait_sources("abc", "1.0.0", want, timeout=90, fetch=f, sleep=tick, now=now)
    except Failed as e:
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
        elif len(args) == 2 and args[0] == "service":
            with open(args[1], encoding="utf-8") as f:
                check_service(f.read())
            print(f"obs: {PROJECT}/{PACKAGE}'s _service is packaging/obs/_service")
        elif args == ["trigger"]:
            trigger(os.environ.get("OBS_SERVICE_TOKEN", ""))
            print(f"obs: {PROJECT}/{PACKAGE}'s source service started")
        elif len(args) >= 4 and args[0] == "sources":
            commit, version, paths = args[1], args[2], args[3:]
            expected = {os.path.basename(p): md5_of(p) for p in paths}
            files = wait_sources(commit, version, expected)
            print(f"obs: sources are {version} from {commit}; " + ", ".join(f"{n} {files[n]}" for n in sorted(expected)))
            summary(f"OBS sources: `{version}` from `{commit}`, " + ", ".join(f"`{n}`" for n in sorted(expected)) + " byte for byte")
        elif args[:1] == ["watch"] and len(args) in (1, 3) and (len(args) == 1 or args[1] == "--timeout"):
            table = watch(timeout=int(args[2]) if len(args) == 3 else 4 * 3600)
            print(table)
            summary(f"### OBS builds of {PROJECT}/{PACKAGE}\n\n{table}")
        else:
            sys.exit(__doc__.split("\n\n")[1])
    except Failed as e:
        print(f"obs: {e}", file=sys.stderr)
        summary(f"### OBS: failed\n\n{e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
