#!/usr/bin/env python3
"""Tell IndexNow search engines (Bing, Yandex, Seznam, Naver...) that the site's pages changed.

    scripts/docs/indexnow.py [--config mkdocs.yml] --sitemap SITEMAP [--dry-run]

Run by docs-publish.yml after a release took `latest` and its pages are live. It submits every
URL in SITEMAP (the root sitemap.xml: the `latest` pages, their canonical URLs) under
extra.site_root to https://api.indexnow.org/indexnow, which shares them with every engine that
takes part. Google doesn't; it reads the sitemap.

The key (extra.indexnow_key in mkdocs.yml) isn't a secret: it proves the submitter controls the
site because the site serves it, as <site_root><key>.txt (scripts/docs/publish.py writes that
file). The key file's directory limits the URLs the key may submit, so a key under
/cantainer/ covers the whole site and no other github.io site.

Never fails the run: a refusal is reported as a warning (the pages are published either way,
and the engines still find them through the sitemap). Python standard library only.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ENDPOINT = "https://api.indexnow.org/indexnow"
KEY = re.compile(r"^[0-9a-f]{8,128}$")
SITEMAP_NS = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
# https://www.indexnow.org/documentation, "Response format".
MEANING = {
    400: "bad request (invalid format)",
    403: "key not valid (key file not found, or it doesn't hold the key)",
    422: "URLs don't belong to the host, or the key doesn't match the schema",
    429: "too many requests (potential spam)",
}


def config(path):
    """(site_root, key or None) from mkdocs.yml's extra section."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    root = re.search(r"^\s*site_root:\s*(\S+)", text, re.M)
    key = re.search(r"^\s*indexnow_key:\s*\"?([^\s\"]*)\"?\s*$", text, re.M)
    if not root:
        raise ValueError(f"{path} has no extra.site_root")
    key = key.group(1) if key and key.group(1) else None
    if key is not None and not KEY.match(key):
        raise ValueError("extra.indexnow_key must be 8 to 128 lowercase hexadecimal characters")
    return root.group(1).rstrip("/") + "/", key


def sitemap_urls(xml_text, root):
    """The sitemap's <loc> URLs under root, in order, without duplicates."""
    urls = []
    for loc in ET.fromstring(xml_text).iter(f"{SITEMAP_NS}loc"):
        url = (loc.text or "").strip()
        if url.startswith(root) and url not in urls:
            urls.append(url)
    return urls


def payload(root, key, urls):
    host = re.match(r"^https?://([^/]+)/", root).group(1)
    return {"host": host, "key": key, "keyLocation": f"{root}{key}.txt", "urlList": urls}


def submit(body, opener=urllib.request.urlopen):
    """(ok, message) for one POST of body."""
    req = urllib.request.Request(
        ENDPOINT, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json; charset=utf-8"})
    try:
        with opener(req, timeout=30) as resp:
            status = resp.status
    except urllib.error.HTTPError as e:
        status = e.code
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return False, f"IndexNow unreachable: {e}"
    n = len(body["urlList"])
    if status == 200:
        return True, f"IndexNow: {n} URLs submitted"
    if status == 202:
        return True, f"IndexNow: {n} URLs received; the key is still being checked"
    return False, f"IndexNow refused {n} URLs: HTTP {status}, {MEANING.get(status, 'unexpected')}"


def key_served(root, key, opener=urllib.request.urlopen):
    """Whether <root><key>.txt is live and holds the key (else every engine answers 403)."""
    try:
        with opener(f"{root}{key}.txt", timeout=30) as resp:
            return resp.read().decode("utf-8", "replace").strip() == key
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def main(argv=None, opener=urllib.request.urlopen):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default="mkdocs.yml")
    ap.add_argument("--sitemap", required=True)
    ap.add_argument("--dry-run", action="store_true", help="print the request, send nothing")
    a = ap.parse_args(argv)

    root, key = config(a.config)
    if key is None:
        print("indexnow.py: no extra.indexnow_key in mkdocs.yml; nothing submitted")
        return 0
    with open(a.sitemap, encoding="utf-8") as f:
        urls = sitemap_urls(f.read(), root)
    if not urls:
        print(f"::warning::indexnow.py: {a.sitemap} has no URLs under {root}; nothing submitted")
        return 0
    body = payload(root, key, urls[:10000])
    if a.dry_run:
        print(json.dumps(body, indent=2))
        return 0
    if not key_served(root, key, opener):
        print(f"::warning::indexnow.py: {body['keyLocation']} doesn't serve the key; "
              "nothing submitted")
        return 0
    ok, message = submit(body, opener)
    print(message if ok else f"::warning::indexnow.py: {message}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
