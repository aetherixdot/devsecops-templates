#!/usr/bin/env python3
"""Security Dashboard: one table for every security check of a service, plus a DETAILED report per check.

Shown in the pipeline log, as Markdown pages (Azure: run -> Extensions tab, one section per check;
GitHub: run -> Summary), and saved as files in the security-reports artifact. Also the pass/fail gate.

Reads from --dir (missing files show as NOT RUN):
  sonar.json, sonar-gate.json    SonarQube numbers (+ every open issue when SONAR_TOKEN is set)
  ossindex.json                  Nexus / Sonatype OSS Index (scripts/ossindex_scan.py)
  dependency-check-report.json   OWASP Dependency-Check (-Dformat=ALL)
  semgrep.json                   Semgrep (SQL injection, formula injection, other code security)
  gitleaks-report.json           Gitleaks (the secret itself is never printed)
  trivy-fs.json                  Aqua Trivy: libraries, Dockerfile / config mistakes, secrets in files
  trivy-image.json               Aqua Trivy: built Docker image

Writes --markdown (summary page) and, next to it, details/<check>.md (one detailed report per check).
Exit code 1 when a check fails (severity at or above --fail-on, any leaked secret, SonarQube limits or gate).
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.parse
import urllib.request

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
RANK = {s: i for i, s in enumerate(ORDER)}
SERVICE_DIR = ""


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def norm(sev):
    s = str(sev or "").upper()
    return {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW", "MODERATE": "MEDIUM", "UNKNOWN": "LOW",
            "BLOCKER": "CRITICAL", "MAJOR": "MEDIUM", "MINOR": "LOW"}.get(s, s if s in RANK else "LOW")


def short(text, n=160):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n - 3] + "..."


def md_cell(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ")


class Row:
    """One check on the dashboard. Each finding: severity, title, where, fix, detail, url."""

    def __init__(self, check, tool, link="", about=""):
        self.check, self.tool, self.link, self.about = check, tool, link, about
        self.counts = {s: 0 for s in ORDER}
        self.findings = []
        self.status = None        # None = decide from counts
        self.note = ""
        self.slug = re.sub(r"[^a-z0-9]+", "-", f"{tool} {check}".lower()).strip("-")

    def add(self, sev, title, where="", fix="", detail="", url="", count=True):
        sev = norm(sev)
        if count:
            self.counts[sev] += 1
        self.findings.append({"sev": sev, "title": short(title, 140), "where": where, "fix": short(fix, 120),
                              "detail": short(detail, 300), "url": url or ""})

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: RANK[f["sev"]])


def repo_file_url(path, line=None, commit=None):
    """Link to a file (and line) in the repository on GitHub / Azure Repos, for the commit being built."""
    e = os.environ
    if e.get("GITHUB_REPOSITORY"):
        base, sha = f"{e.get('GITHUB_SERVER_URL', 'https://github.com')}/{e['GITHUB_REPOSITORY']}", commit or e.get("GITHUB_SHA", "HEAD")
    elif e.get("BUILD_REPOSITORY_URI"):
        base, sha = e["BUILD_REPOSITORY_URI"].rstrip("/"), commit or e.get("BUILD_SOURCEVERSION", "HEAD")
        if base.endswith(".git"):
            base = base[:-4]
    else:
        return ""
    path = re.sub(r"^\./", "", str(path or "").replace("\\", "/"))
    if not path:
        return ""
    if "github.com" in base:
        return f"{base}/blob/{sha}/{path}" + (f"#L{line}" if line else "")
    return f"{base}?path=/{path}&version=GC{sha}" + (f"&line={line}&lineEnd={line}&lineStartColumn=1" if line else "")


def cve_url(vid, given=""):
    if given:
        return given
    vid = str(vid or "")
    if vid.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{vid}"
    if vid.startswith("GHSA-"):
        return f"https://github.com/advisories/{vid}"
    return ""


def in_service(path):
    return "/".join(p for p in (SERVICE_DIR, str(path or "")) if p).replace("\\", "/")


# ------------------------------------------------------------------ SonarQube
def sonar_issues(host, key):
    """Every open issue from SonarQube (needs SONAR_TOKEN); empty list when not available."""
    tok = os.environ.get("SONAR_TOKEN", "")
    if not tok or tok.startswith("$("):
        return None
    auth = {"Authorization": "Basic " + base64.b64encode((tok + ":").encode()).decode()}
    out, page = [], 1
    try:
        while page <= 10:
            q = urllib.parse.urlencode({"componentKeys": key, "resolved": "false", "ps": 500, "p": page})
            r = json.load(urllib.request.urlopen(urllib.request.Request(f"{host}/api/issues/search?{q}", headers=auth), timeout=30))
            out += r.get("issues", [])
            if page * 500 >= r.get("paging", {}).get("total", 0):
                break
            page += 1
    except Exception as e:      # the dashboard must not fail because SonarQube is slow
        print(f"  SonarQube issue list not available: {e}")
        return None
    return out


def sonar_rows(d, gate_blocks):
    s = load(os.path.join(d, "sonar.json"))
    g = load(os.path.join(d, "sonar-gate.json")) or {}
    dash = (s or {}).get("dashboard", "")
    r = Row("Code quality + code security", "SonarQube", dash,
            "Bugs, vulnerabilities, code smells and duplicated code found by SonarQube in ALL code.")
    if s is None:
        r.status, r.note = "NOT RUN", "no SonarQube report"
        return [r]
    r.counts["HIGH"] = int(s.get("security") or 0)
    r.counts["MEDIUM"] = int(s.get("reliability") or 0)
    r.counts["LOW"] = int(s.get("maintainability") or 0)
    r.note = (f"Security {s.get('security_rating', '-')} {s.get('security', 0):g} | Reliability {s.get('reliability_rating', '-')} "
              f"{s.get('reliability', 0):g} | Maintainability {s.get('maintainability_rating', '-')} {s.get('maintainability', 0):g} | "
              f"Duplication {s.get('duplication', '-')}% | Coverage {s.get('coverage', '-')}% | Gate {g.get('gate', '-')}")
    failed = list(s.get("failed") or [])
    if gate_blocks and g.get("gate") == "ERROR":
        failed.append("quality gate ERROR")
    r.status = "FAIL" if failed else "PASS"
    if "/dashboard?id=" not in dash:
        return [r]
    host, key = dash.split("/dashboard?id=", 1)
    issues_url = f"{host}/project/issues?id={key}&resolved=false"
    if failed:
        r.add("HIGH", "Over the limits: " + ", ".join(failed), "whole project", "fix the issues below", url=dash, count=False)
    for sev, label, quality, n in (("HIGH", "Security issues", "SECURITY", s.get("security")),
                                   ("MEDIUM", "Reliability issues", "RELIABILITY", s.get("reliability")),
                                   ("LOW", "Maintainability issues", "MAINTAINABILITY", s.get("maintainability"))):
        if n:
            r.add(sev, f"{label}: {int(n)} (all of them)", "SonarQube", url=f"{issues_url}&impactSoftwareQualities={quality}", count=False)
    r.add("LOW", f"Duplicated lines: {s.get('duplication', '-')}% - files with the most copied code", "SonarQube",
          "move the copied code into one shared method / class",
          url=f"{host}/component_measures?id={key}&metric=duplicated_lines_density&view=list", count=False)
    r.add("LOW", "Security hotspots to review", "SonarQube", url=f"{host}/security_hotspots?id={key}", count=False)
    sev_map = {"HIGH": "HIGH", "BLOCKER": "CRITICAL", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFO": "LOW"}
    for i in sonar_issues(host, key) or []:
        imp = (i.get("impacts") or [{}])[0]
        path = i.get("component", "").split(":", 1)[-1]
        where = f"{path}:{i['line']}" if i.get("line") else path
        r.add(sev_map.get(imp.get("severity", ""), norm(i.get("severity"))),
              f"[{imp.get('softwareQuality', i.get('type', '')).title()}] {i.get('message', '')}", where,
              f"rule {i.get('rule', '')}", url=f"{host}/project/issues?id={key}&open={i.get('key')}", count=False)
    return [r]


# ------------------------------------------------------------------ Nexus / OSS Index
def ossindex_rows(d):
    o = load(os.path.join(d, "ossindex.json"))
    r = Row("Dependency vulnerabilities", "Nexus (Sonatype OSS Index)", "https://guide.sonatype.com",
            "Known vulnerabilities (CVEs) in the libraries of every service (pom.xml, package-lock.json).")
    if o is None:
        r.status, r.note = "NOT RUN", "no OSS Index report"
        return [r]
    if o.get("status") in ("NOT CONFIGURED", "ERROR"):
        r.status, r.note = o["status"], o.get("message", "")
        return [r]
    for f in o.get("findings", []):
        comp = f.get("component", "")
        name = comp.replace("pkg:", "")
        url = f.get("url") or (f"https://guide.sonatype.com/vulnerability/{f['id']}" if str(f.get("id", "")).startswith("CVE-") else "")
        r.add(f["severity"], f"{f['id']} (CVSS {f.get('score')}) {f.get('title', '')}", name,
              "upgrade this library to a version without the CVE (see link)", f.get("description", ""), url)
    for f in o.get("ignored", []):
        url = f.get("url") or (f"https://guide.sonatype.com/vulnerability/{f['id']}" if str(f.get("id", "")).startswith("CVE-") else "")
        r.add("INFO", f"IGNORED {f['id']} (CVSS {f.get('score')}) {f.get('title', '')}", f.get("component", "").replace("pkg:", ""),
              f"accepted until {f.get('until') or '-'}: {f.get('reason', '')} ({f.get('rule', '')})", f.get("description", ""), url, count=False)
    ign = len(o.get("ignored", []))
    r.note = f"{o.get('components', 0)} components checked" + (f", {ign} accepted in .security/nexus-ignore.txt" if ign else "")
    return [r]


def depcheck_rows(d):
    j = load(os.path.join(d, "dependency-check-report.json"))
    if j is None:
        return []          # OWASP Dependency-Check only runs in dev and release
    r = Row("Dependency vulnerabilities (NVD)", "OWASP Dependency-Check", "https://nvd.nist.gov",
            "Known vulnerabilities from the US National Vulnerability Database in the backend libraries.")
    for dep in j.get("dependencies", []):
        for v in dep.get("vulnerabilities") or []:
            r.add(v.get("severity"), f"{v.get('name')} {short(v.get('description', ''), 90)}", dep.get("fileName", ""),
                  "upgrade this library", v.get("description", ""), cve_url(v.get("name")))
    return [r]


# ------------------------------------------------------------------ Semgrep
def semgrep_rows(d):
    j = load(os.path.join(d, "semgrep.json"))
    sql = Row("SQL injection", "Semgrep", "https://semgrep.dev/p/sql-injection",
              "SQL built from user input (string concatenation / format) instead of parameters.")
    formula = Row("Formula (CSV) injection", "Semgrep", "https://owasp.org/www-community/attacks/CSV_Injection",
                  "CSV / Excel exports where a cell starting with = + - @ would run as a formula.")
    other = Row("Other code security (SAST)", "Semgrep", "https://semgrep.dev/explore",
                "Other insecure code patterns (XSS, weak crypto, unsafe deserialization, ...).")
    if j is None:
        for r in (sql, formula, other):
            r.status, r.note = "NOT RUN", "no Semgrep report"
        return [sql, formula, other]
    for x in j.get("results", []):
        extra = x.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = " ".join(meta.get("cwe", []) if isinstance(meta.get("cwe"), list) else [str(meta.get("cwe", ""))])
        cid = x.get("check_id", "")
        line = x.get("start", {}).get("line")
        target = sql if ("CWE-89" in cwe or "sql" in cid.lower()) else \
            formula if ("CWE-1236" in cwe or "formula" in cid.lower() or "csv" in cid.lower()) else other
        refs = meta.get("references") or []
        target.add(extra.get("severity"), extra.get("message") or cid.split(".")[-1], f"{x.get('path')}:{line}",
                   f"rule {cid.split('.')[-1]}" + (f" - {refs[0]}" if refs else ""), cwe, repo_file_url(x.get("path"), line))
    files = len(j.get("paths", {}).get("scanned", []))
    for r in (sql, formula, other):
        r.note = f"{files} files scanned"
    if j.get("errors"):
        other.note += f", {len(j['errors'])} scan errors"
    return [sql, formula, other]


# ------------------------------------------------------------------ Gitleaks
def gitleaks_rows(d):
    j = load(os.path.join(d, "gitleaks-report.json"))
    r = Row("Secret leaks", "Gitleaks", "https://github.com/gitleaks/gitleaks",
            "Passwords, API keys and tokens written in the code. The secret value itself is never shown here.")
    if j is None:
        r.status, r.note = "NOT RUN", "no Gitleaks report"
        return [r]
    for x in j or []:
        r.add("CRITICAL", f"{x.get('Description') or x.get('RuleID')} ({x.get('RuleID')})",
              f"{x.get('File')}:{x.get('StartLine')} (commit {str(x.get('Commit', ''))[:8]}" + (f", {x['Author']})" if x.get('Author') else ")"),
              "change (rotate) this secret, remove it from the code, read it from an environment variable",
              url=repo_file_url(x.get("File"), x.get("StartLine"), x.get("Commit") or None))
    return [r]


# ------------------------------------------------------------------ Aqua Trivy
def trivy_rows(d, name, check):
    in_repo = name == "trivy-fs.json"     # file paths of a filesystem scan are relative to the service folder
    j = load(os.path.join(d, name))
    about = ("Vulnerable libraries, Dockerfile / config mistakes and secrets in the service folder." if in_repo
             else "Vulnerabilities in the built Docker image (base OS packages + libraries), before it is deployed.")
    r = Row(check, "Aqua Trivy", "https://avd.aquasec.com", about)
    if j is None:
        r.status, r.note = "NOT RUN", f"no {name}"
        return [r]
    seen = set()
    for res in j.get("Results") or []:
        tgt = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            k = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if k in seen:
                continue
            seen.add(k)
            fix = f"upgrade {v.get('PkgName')} to {v.get('FixedVersion')}" if v.get("FixedVersion") else "no fixed version yet"
            r.add(v.get("Severity"), f"{v.get('VulnerabilityID')} {v.get('Title') or ''}",
                  f"{v.get('PkgName')} {v.get('InstalledVersion')} ({tgt})", fix, v.get("Description", ""),
                  cve_url(v.get("VulnerabilityID"), v.get("PrimaryURL", "")))
        for m in res.get("Misconfigurations") or []:
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            url = repo_file_url(in_service(tgt), line) if in_repo else ""
            r.add(m.get("Severity"), f"{m.get('ID')} {m.get('Title')}", f"{tgt}:{line}" if line else tgt,
                  m.get("Resolution", ""), m.get("Message") or m.get("Description", ""), url or m.get("PrimaryURL", ""))
        for s in res.get("Secrets") or []:
            url = repo_file_url(in_service(tgt), s.get("StartLine")) if in_repo else ""
            r.add(s.get("Severity"), f"Secret: {s.get('Title') or s.get('RuleID')}", f"{tgt}:{s.get('StartLine')}",
                  "change (rotate) this secret and remove it from the files", url=url)
    return [r]


# ------------------------------------------------------------------ links + output
def run_links():
    """Direct links to this run's dashboard page and reports (Azure Pipelines or GitHub Actions)."""
    e, links = os.environ, []
    if e.get("TF_BUILD") and e.get("SYSTEM_COLLECTIONURI") and e.get("BUILD_BUILDID"):
        run = f"{e['SYSTEM_COLLECTIONURI'].rstrip('/')}/{e.get('SYSTEM_TEAMPROJECT', '')}/_build/results?buildId={e['BUILD_BUILDID']}".replace(" ", "%20")
        links += [("Dashboard page (all detailed reports)", run + "&view=ms.vss-build-web.run-extensions-tab"),
                  ("Report files (artifacts)", run + "&view=artifacts&type=publishedArtifacts")]
    elif e.get("GITHUB_RUN_ID"):
        links.append(("Dashboard page (all detailed reports)",
                      f"{e.get('GITHUB_SERVER_URL', 'https://github.com')}/{e.get('GITHUB_REPOSITORY')}/actions/runs/{e['GITHUB_RUN_ID']}"))
    return links


def detail_markdown(r, icon, limit):
    c = r.counts
    md = [f"## {r.check} - {r.tool}: **{icon[r.status]}**", "",
          f"{r.about}", "",
          f"Critical **{c['CRITICAL']}** · High **{c['HIGH']}** · Medium **{c['MEDIUM']}** · Low **{c['LOW']}**"
          + (f" · Tool: [{r.tool}]({r.link})" if r.link else ""), ""]
    if r.note:
        md += [f"_{r.note}_", ""]
    rows = r.sorted_findings()
    if not rows:
        md.append("No findings." if r.status == "PASS" else f"No details ({icon[r.status]}).")
        return md
    md += ["| # | Severity | Finding | Where | How to fix | Link |", "|---:|---|---|---|---|---|"]
    for n, f in enumerate(rows[:limit], 1):
        link = f"[open]({f['url']})" if f["url"] else ""
        title = md_cell(f["title"]) + (f"<br><sub>{md_cell(f['detail'])}</sub>" if f["detail"] else "")
        md.append(f"| {n} | `{f['sev']}` | {title} | {md_cell(f['where'])} | {md_cell(f['fix'])} | {link} |")
    if len(rows) > limit:
        md += ["", f"... and {len(rows) - limit} more: see the report files (artifacts)."]
    return md


def important_markdown(service, rows, limit):
    """One short report for any service: the CRITICAL, HIGH and MEDIUM findings of every check together."""
    found = sorted(((f, r.tool) for r in rows for f in r.findings if RANK[f["sev"]] <= RANK["MEDIUM"]),
                   key=lambda item: RANK[item[0]["sev"]])
    md = [f"## Important bugs - {service}", ""]
    missing = [f"{r.check} ({r.tool})" for r in rows if r.status in ("NOT RUN", "NOT CONFIGURED", "ERROR")]
    if missing:       # an empty list must not look clean when a check did not run
        md += [f"**Incomplete: no result from {', '.join(missing)}.**", ""]
    if not found:
        md.append("No critical, high or medium findings from the checks that ran.")
        return md
    md += [", ".join(f"{s.title()} **{sum(f['sev'] == s for f, _ in found)}**" for s in ORDER[:3]), "",
           "| # | Severity | Tool | Problem | Where | How to fix | Link |", "|---:|---|---|---|---|---|---|"]
    for n, (f, tool) in enumerate(found[:limit], 1):
        link = f"[open]({f['url']})" if f["url"] else ""
        md.append(f"| {n} | `{f['sev']}` | {tool} | {md_cell(f['title'])} | {md_cell(f['where'])} | {md_cell(f['fix'])} | {link} |")
    if len(found) > limit:
        md += ["", f"... and {len(found) - limit} more: see the report for each check."]
    return md


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--service", required=True)
    ap.add_argument("--fail-on", default="HIGH", choices=ORDER)
    ap.add_argument("--sonar-gate-blocks", default="true")
    ap.add_argument("--markdown")
    ap.add_argument("--service-dir", default="", help="service folder in the repo, for file links of the Trivy filesystem scan")
    ap.add_argument("--max-md", type=int, default=200, help="findings per check in each detailed report")
    ap.add_argument("--max-log", type=int, default=15, help="findings per check printed in the log")
    a = ap.parse_args()
    global SERVICE_DIR
    SERVICE_DIR = "" if a.service_dir in (".", "./") else a.service_dir.strip("/")
    fail_rank = RANK[a.fail_on]

    rows = (sonar_rows(a.dir, a.sonar_gate_blocks.lower() == "true") + ossindex_rows(a.dir) + depcheck_rows(a.dir)
            + semgrep_rows(a.dir) + gitleaks_rows(a.dir)
            + trivy_rows(a.dir, "trivy-fs.json", "Libraries, Dockerfile, config")
            + trivy_rows(a.dir, "trivy-image.json", "Docker image"))

    for r in rows:
        if r.status is None:
            blocking = sum(n for s, n in r.counts.items() if RANK[s] <= fail_rank)
            if r.tool == "Gitleaks":
                blocking = sum(r.counts.values())
            r.status = "FAIL" if blocking else "PASS"

    icon = {"PASS": "PASS", "FAIL": "FAIL", "NOT RUN": "NOT RUN", "NOT CONFIGURED": "NOT SET", "ERROR": "ERROR"}
    failed = [r for r in rows if r.status in ("FAIL", "ERROR")]
    warn = [r for r in rows if r.status in ("NOT RUN", "NOT CONFIGURED")]
    links = run_links()

    # ---------------- log ----------------
    w = 78
    print("=" * w)
    print(f" SECURITY DASHBOARD - {a.service}   (fails on {a.fail_on} and above, any leaked secret, SonarQube limits)")
    print("=" * w)
    print(f" {'Check':<32} {'Tool':<27} {'Result':<8} {'Crit':>4} {'High':>4} {'Med':>4} {'Low':>4}")
    print(" " + "-" * (w - 1))
    for r in rows:
        c = r.counts
        print(f" {r.check:<32} {r.tool:<27} {icon[r.status]:<8} {c['CRITICAL']:>4} {c['HIGH']:>4} {c['MEDIUM']:>4} {c['LOW']:>4}")
    print(" " + "-" * (w - 1))
    for r in rows:
        c = r.counts
        print("")
        print(f" ==== {r.check} ({r.tool}): {icon[r.status]} - {len(r.findings)} findings ====")
        print(f"   {r.about}")
        if r.note:
            print(f"   {r.note}")
        if r.link:
            print(f"   Tool: {r.link}")
        for f in r.sorted_findings()[:a.max_log]:
            print(f"   [{f['sev']:<8}] {f['title']}")
            if f["where"]:
                print(f"              where: {f['where']}")
            if f["fix"]:
                print(f"              fix:   {f['fix']}")
            if f["url"]:
                print(f"              link:  {f['url']}")
        if len(r.findings) > a.max_log:
            print(f"   ... {len(r.findings) - a.max_log} more in the detailed report (Dashboard page / report files)")
    print("")
    print("=" * w)
    if failed:
        print(f" RESULT: FAILED - {', '.join(f'{r.check} ({r.tool})' for r in failed)}")
    else:
        print(" RESULT: PASSED" + (f" (not run: {', '.join(r.tool for r in warn)})" if warn else ""))
    for label, url in links:
        print(f" {label}: {url}")
    print("=" * w)

    # ---------------- markdown: summary page + one detailed report per check ----------------
    if a.markdown:
        out_dir = os.path.dirname(os.path.abspath(a.markdown))
        det_dir = os.path.join(out_dir, "details")
        os.makedirs(det_dir, exist_ok=True)
        md = [f"# Security Dashboard - {a.service}", "",
              f"**Result: {'FAILED' if failed else 'PASSED'}** (fails on {a.fail_on} and above, any leaked secret, SonarQube limits)", "",
              "| Check | Tool | Result | Critical | High | Medium | Low | Findings |",
              "|---|---|---|---:|---:|---:|---:|---:|"]
        for r in rows:
            c = r.counts
            tool = f"[{r.tool}]({r.link})" if r.link else r.tool
            md.append(f"| {r.check} | {tool} | **{icon[r.status]}** | {c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} | {len(r.findings)} |")
        if links:
            md += [""] + [f"- **{label}:** {url}" for label, url in links]
        md += ["", "Detailed report for every check: in the sections below this one (one section per check), "
                   "and as files in the report artifact (`details/*.md`)."]
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")
        important = os.path.join(det_dir, "00-important-bugs.md")
        with open(important, "w", encoding="utf-8") as f:
            f.write("\n".join(important_markdown(a.service, rows, a.max_md)) + "\n")
        detail_files = [important]
        for n, r in enumerate(rows, 1):
            path = os.path.join(det_dir, f"{n:02d}-{r.slug}.md")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(detail_markdown(r, icon, a.max_md)) + "\n")
            detail_files.append(path)
        if os.environ.get("GITHUB_STEP_SUMMARY"):     # GitHub: summary + every detailed report on the run page
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                f.write("\n".join(md) + "\n")
                for p in detail_files:
                    f.write("\n" + open(p, encoding="utf-8").read())
        if os.environ.get("TF_BUILD"):                 # Azure: run -> Extensions tab, one section per check
            print(f"##vso[task.uploadsummary]{os.path.abspath(a.markdown)}")
            for p in detail_files:
                print(f"##vso[task.uploadsummary]{p}")
            if failed:
                print("##vso[task.logissue type=error]Security Dashboard: " + ", ".join(f"{r.check} ({r.tool})" for r in failed) + " failed")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
