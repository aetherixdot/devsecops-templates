#!/usr/bin/env python3
"""Security Dashboard: one table for every security check of a service, printed in the pipeline log,
written as Markdown (Azure build Summary tab / GitHub job summary), and used as the pass/fail gate.

Reads from --dir (missing files show as NOT RUN):
  sonar.json             SonarQube report step (pipelines)
  ossindex.json          security/ossindex_scan.py  (Nexus / Sonatype OSS Index)
  dependency-check-report.json   OWASP Dependency-Check (-Dformat=ALL)
  semgrep.json           Semgrep (SQL injection, formula injection, other code security)
  gitleaks-report.json   Gitleaks
  trivy-fs.json          Aqua Trivy: libraries, Dockerfile / config mistakes, secrets in files
  trivy-image.json       Aqua Trivy: built Docker image

Exit code 1 when a check fails (severity at or above --fail-on, any leaked secret, SonarQube limits or gate).
"""
import argparse
import json
import os
import sys

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
RANK = {s: i for i, s in enumerate(ORDER)}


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


class Row:
    def __init__(self, check, tool, link=""):
        self.check, self.tool, self.link = check, tool, link
        self.counts = {s: 0 for s in ORDER}
        self.findings = []        # (severity, text)
        self.status = None        # None = decide from counts
        self.note = ""

    def add(self, sev, text):
        sev = norm(sev)
        self.counts[sev] += 1
        self.findings.append((sev, text))


def sonar_rows(d, fail_rank, gate_blocks):
    s = load(os.path.join(d, "sonar.json"))
    g = load(os.path.join(d, "sonar-gate.json")) or {}
    r = Row("Code quality + code security", "SonarQube", (s or {}).get("dashboard", ""))
    if s is None:
        r.status, r.note = "NOT RUN", "no SonarQube report"
        return [r]
    r.counts["HIGH"] = int(s.get("security") or 0)
    r.counts["MEDIUM"] = int(s.get("reliability") or 0)
    r.counts["LOW"] = int(s.get("maintainability") or 0)
    r.note = (f"Security {s.get('security_rating', '-')} {s.get('security', 0)} | Reliability {s.get('reliability_rating', '-')} "
              f"{s.get('reliability', 0)} | Maintainability {s.get('maintainability_rating', '-')} {s.get('maintainability', 0)} | "
              f"Duplication {s.get('duplication', '-')}% | Coverage {s.get('coverage', '-')}% | Gate {g.get('gate', '-')}")
    failed = list(s.get("failed") or [])
    if gate_blocks and g.get("gate") == "ERROR":
        failed.append("quality gate ERROR")
    r.status = "FAIL" if failed else "PASS"
    if failed:
        r.findings.append(("HIGH", "over the limits: " + ", ".join(failed)))
    return [r]


def ossindex_rows(d):
    o = load(os.path.join(d, "ossindex.json"))
    r = Row("Dependency vulnerabilities", "Nexus (Sonatype OSS Index)", "https://ossindex.sonatype.org")
    if o is None:
        r.status, r.note = "NOT RUN", "no OSS Index report"
        return [r]
    if o.get("status") in ("NOT CONFIGURED", "ERROR"):
        r.status, r.note = o["status"], o.get("message", "")
        return [r]
    for f in o.get("findings", []):
        r.add(f["severity"], f"{f['id']} ({f.get('score')}) {f['component']} - {f.get('title', '')[:80]}")
    r.note = f"{o.get('components', 0)} components checked"
    return [r]


def depcheck_rows(d):
    j = load(os.path.join(d, "dependency-check-report.json"))
    if j is None:
        return []          # OWASP Dependency-Check only runs in dev and release
    r = Row("Dependency vulnerabilities (NVD)", "OWASP Dependency-Check")
    for dep in j.get("dependencies", []):
        for v in dep.get("vulnerabilities") or []:
            r.add(v.get("severity"), f"{v.get('name')} {dep.get('fileName', '')}")
    return [r]


def semgrep_rows(d):
    j = load(os.path.join(d, "semgrep.json"))
    sql = Row("SQL injection", "Semgrep")
    formula = Row("Formula (CSV) injection", "Semgrep")
    other = Row("Other code security (SAST)", "Semgrep")
    if j is None:
        for r in (sql, formula, other):
            r.status, r.note = "NOT RUN", "no Semgrep report"
        return [sql, formula, other]
    for x in j.get("results", []):
        meta = x.get("extra", {}).get("metadata", {}) or {}
        cwe = " ".join(meta.get("cwe", []) if isinstance(meta.get("cwe"), list) else [str(meta.get("cwe", ""))])
        cid = x.get("check_id", "")
        text = f"{x.get('path')}:{x.get('start', {}).get('line')} {cid.split('.')[-1]}"
        if "CWE-89" in cwe or "sql" in cid.lower():
            sql.add(x["extra"].get("severity"), text)
        elif "CWE-1236" in cwe or "formula" in cid.lower() or "csv" in cid.lower():
            formula.add(x["extra"].get("severity"), text)
        else:
            other.add(x["extra"].get("severity"), text)
    rules = len(j.get("paths", {}).get("scanned", []))
    for r in (sql, formula, other):
        r.note = f"{rules} files scanned"
    if j.get("errors"):
        other.note += f", {len(j['errors'])} scan errors"
    return [sql, formula, other]


def gitleaks_rows(d):
    j = load(os.path.join(d, "gitleaks-report.json"))
    r = Row("Secret leaks", "Gitleaks")
    if j is None:
        r.status, r.note = "NOT RUN", "no Gitleaks report"
        return [r]
    for x in j or []:
        r.add("CRITICAL", f"{x.get('File')}:{x.get('StartLine')} {x.get('RuleID')}")
    return [r]


def trivy_rows(d, name, check):
    j = load(os.path.join(d, name))
    r = Row(check, "Aqua Trivy")
    if j is None:
        r.status, r.note = "NOT RUN", f"no {name}"
        return [r]
    for res in j.get("Results") or []:
        tgt = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            r.add(v.get("Severity"), f"{v.get('VulnerabilityID')} {v.get('PkgName')} {v.get('InstalledVersion')} -> {v.get('FixedVersion') or 'no fix'} ({tgt})")
        for m in res.get("Misconfigurations") or []:
            r.add(m.get("Severity"), f"{m.get('ID')} {m.get('Title')} ({tgt})")
        for s in res.get("Secrets") or []:
            r.add(s.get("Severity"), f"secret {s.get('RuleID')} ({tgt}:{s.get('StartLine')})")
    return [r]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--service", required=True)
    ap.add_argument("--fail-on", default="HIGH", choices=ORDER)
    ap.add_argument("--sonar-gate-blocks", default="true")
    ap.add_argument("--markdown")
    a = ap.parse_args()
    fail_rank = RANK[a.fail_on]

    rows = (sonar_rows(a.dir, fail_rank, a.sonar_gate_blocks.lower() == "true") + ossindex_rows(a.dir) + depcheck_rows(a.dir)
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
        if r.note:
            print(f" {r.tool} / {r.check}: {r.note}")
    for r in rows:
        shown = sorted(r.findings, key=lambda f: RANK[f[0]])[:15]
        if shown:
            print("")
            print(f" ---- {r.check} ({r.tool}): {len(r.findings)} findings{' (top 15)' if len(r.findings) > 15 else ''} ----")
            for sev, text in shown:
                print(f"   [{sev:<8}] {text}")

    failed = [r for r in rows if r.status in ("FAIL", "ERROR")]
    warn = [r for r in rows if r.status in ("NOT RUN", "NOT CONFIGURED")]
    print("")
    print("=" * w)
    if failed:
        print(f" RESULT: FAILED - {', '.join(f'{r.check} ({r.tool})' for r in failed)}")
    else:
        print(" RESULT: PASSED" + (f" (not run: {', '.join(r.tool for r in warn)})" if warn else ""))
    print("=" * w)

    if a.markdown:
        md = [f"# Security Dashboard - {a.service}", "",
              f"**Result: {'FAILED' if failed else 'PASSED'}** (fails on {a.fail_on} and above, any leaked secret, SonarQube limits)", "",
              "| Check | Tool | Result | Critical | High | Medium | Low |", "|---|---|---|---:|---:|---:|---:|"]
        for r in rows:
            c = r.counts
            tool = f"[{r.tool}]({r.link})" if r.link else r.tool
            md.append(f"| {r.check} | {tool} | **{icon[r.status]}** | {c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} |")
        notes = [f"- **{r.tool} / {r.check}:** {r.note}" for r in rows if r.note]
        if notes:
            md += ["", "## Notes", ""] + notes
        for r in rows:
            shown = sorted(r.findings, key=lambda f: RANK[f[0]])[:15]
            if shown:
                md += ["", f"## {r.check} ({r.tool}) - {len(r.findings)} findings", ""]
                md += [f"- `{sev}` {text}" for sev, text in shown]
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")
        if os.environ.get("TF_BUILD"):        # Azure Pipelines: show it on the build Summary tab
            print(f"##vso[task.uploadsummary]{os.path.abspath(a.markdown)}")
        if failed and os.environ.get("TF_BUILD"):
            print("##vso[task.logissue type=error]Security Dashboard: " + ", ".join(f"{r.check} ({r.tool})" for r in failed) + " failed")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
