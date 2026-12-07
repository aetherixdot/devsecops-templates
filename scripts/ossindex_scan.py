#!/usr/bin/env python3
"""Nexus dependency scan: checks every dependency against Sonatype OSS Index (the vulnerability data behind Nexus).

Usage (repeat --maven-deps / --package-lock to scan every service in one run):
  ossindex_scan.py --maven-deps deps.txt --package-lock Frontend/package-lock.json --out ossindex.json
  (deps.txt is the output of `mvn dependency:list -DoutputFile=deps.txt`)

Credentials (free account at https://ossindex.sonatype.org, API token on the account page):
  OSSINDEX_USER   account e-mail
  OSSINDEX_TOKEN  API token
  OSSINDEX_URL    optional; default tries Sonatype Guide (https://api.guide.sonatype.com), then https://ossindex.sonatype.org
  Tokens are made at https://guide.sonatype.com -> Settings -> User Tokens (OSS Index moved to Sonatype Guide).

Writes a JSON summary that security_dashboard.py reads. Exit code is always 0; the dashboard decides pass/fail.
"""
import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TOOL = "Nexus (Sonatype OSS Index)"
BATCH = 128


def severity(score):
    s = float(score or 0)
    if s >= 9:
        return "CRITICAL"
    if s >= 7:
        return "HIGH"
    if s >= 4:
        return "MEDIUM"
    return "LOW" if s > 0 else "INFO"


def maven_purls(path):
    # lines look like:  "   org.springframework:spring-core:jar:6.1.13:compile -- module spring.core"
    purls = set()
    for line in open(path, encoding="utf-8", errors="ignore"):
        line = line.strip().split(" -- ")[0].strip()
        parts = line.split(":")
        if len(parts) >= 5 and re.match(r"^[\w.\-]+$", parts[0]):
            group, artifact = parts[0], parts[1]
            version = parts[4] if len(parts) >= 6 else parts[3]  # with classifier: g:a:type:classifier:version:scope
            purls.add(f"pkg:maven/{group}/{artifact}@{version}")
    return sorted(purls)


def npm_purls(path):
    data = json.load(open(path, encoding="utf-8"))
    purls = set()
    for key, pkg in (data.get("packages") or {}).items():
        if not key or "node_modules/" not in key or not pkg.get("version"):
            continue
        name = key.rsplit("node_modules/", 1)[1]
        purls.add(f"pkg:npm/{urllib.parse.quote(name, safe='/')}@{pkg['version']}")
    return sorted(purls)


def query(base, auth, purls):
    url = base.rstrip("/") + "/api/v3/component-report"
    out = []
    for i in range(0, len(purls), BATCH):
        body = json.dumps({"coordinates": purls[i:i + BATCH]}).encode()
        for attempt in range(1, 6):
            req = urllib.request.Request(url, data=body, method="POST", headers={
                "Content-Type": "application/vnd.ossindex.component-report-request.v1+json",
                "Accept": "application/vnd.ossindex.component-report.v1+json",
                "Authorization": auth, "User-Agent": "ci-security-scan"})
            try:
                out += json.load(urllib.request.urlopen(req, timeout=60))
                break
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    raise RuntimeError(f"OSS Index answered HTTP {e.code}: check OSSINDEX_USER / OSSINDEX_TOKEN")
                if e.code == 404:
                    raise LookupError(url)
                if e.code != 429 and e.code < 500:
                    raise RuntimeError(f"OSS Index answered HTTP {e.code}")
                wait = 15 * attempt
            except (urllib.error.URLError, OSError) as e:
                wait = 10 * attempt
                print(f"  OSS Index not reachable ({e}); retry {attempt}/5 in {wait}s")
            time.sleep(wait)
        else:
            raise RuntimeError("OSS Index did not answer after 5 tries")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--maven-deps", action="append", default=[], help="repeat for every Maven service")
    ap.add_argument("--package-lock", action="append", default=[], help="repeat for every npm service")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    result = {"tool": TOOL, "status": "OK", "message": "", "counts": {}, "findings": [], "components": 0}

    def finish():
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        json.dump(result, open(a.out, "w", encoding="utf-8"), indent=2)

    user, token = os.environ.get("OSSINDEX_USER", ""), os.environ.get("OSSINDEX_TOKEN", "")
    if not user or not token or user.startswith("$(") or token.startswith("$("):
        result.update(status="NOT CONFIGURED", message="OSSINDEX_USER / OSSINDEX_TOKEN are not set in the variable group")
        print(f"##vso[task.logissue type=warning]{TOOL}: {result['message']}")
        return finish()

    purls = set()
    for f in a.maven_deps:
        found = maven_purls(f)
        print(f"  {f}: {len(found)} Maven components")
        purls.update(found)
    for f in a.package_lock:
        found = npm_purls(f)
        print(f"  {f}: {len(found)} npm components")
        purls.update(found)
    purls = sorted(purls)
    result["components"] = len(purls)
    print(f"{TOOL}: checking {len(purls)} components")
    auth = "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()
    bases = [os.environ["OSSINDEX_URL"]] if os.environ.get("OSSINDEX_URL") else         ["https://api.guide.sonatype.com", "https://ossindex.sonatype.org"]
    try:
        for base in bases:
            try:
                reports = query(base, auth, purls)
                print(f"{TOOL}: answered by {base}")
                break
            except LookupError:
                print(f"  {base} has no component-report API (HTTP 404), trying the next one")
        else:
            raise RuntimeError("no OSS Index / Sonatype Guide endpoint answered (HTTP 404); set OSSINDEX_URL")
    except RuntimeError as e:
        result.update(status="ERROR", message=str(e))
        print(f"##vso[task.logissue type=error]{TOOL}: {e}")
        return finish()

    for rep in reports:
        for v in rep.get("vulnerabilities") or []:
            sev = severity(v.get("cvssScore"))
            result["counts"][sev] = result["counts"].get(sev, 0) + 1
            result["findings"].append({
                "severity": sev, "score": v.get("cvssScore"), "id": v.get("cve") or v.get("displayName") or v.get("id"),
                "title": v.get("title", ""), "description": v.get("description", ""), "component": rep.get("coordinates", ""), "url": v.get("reference", "")})
    result["findings"].sort(key=lambda f: -(float(f["score"] or 0)))
    for f in result["findings"]:
        print(f"  [{f['severity']:<8}] {f['score']:<4} {f['id']}  {f['component']}  {f['title'][:90]}")
    print(f"{TOOL}: {len(result['findings'])} vulnerabilities in {len(purls)} components")
    finish()


if __name__ == "__main__":
    sys.exit(main())
