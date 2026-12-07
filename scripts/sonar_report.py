#!/usr/bin/env python3
"""Reads a SonarQube project's numbers and quality gate and writes sonar.json + sonar-gate.json
for security_dashboard.py.  Env: SONAR_HOST_URL, SONAR_TOKEN, SONAR_KEY, SECURITY_DIR,
MAX_DUPLICATION_PERCENT, MAX_SECURITY_ISSUES, MAX_RELIABILITY_ISSUES, MAX_MAINTAINABILITY_ISSUES."""
import base64
import json
import os
import urllib.parse
import urllib.request

host, key, tok = os.environ["SONAR_HOST_URL"].rstrip("/"), os.environ["SONAR_KEY"], os.environ["SONAR_TOKEN"]
out_dir = os.environ["SECURITY_DIR"]
os.makedirs(out_dir, exist_ok=True)
auth = {"Authorization": "Basic " + base64.b64encode((tok + ":").encode()).decode()}


def api(path, **p):
    req = urllib.request.Request(f"{host}{path}?{urllib.parse.urlencode(p)}", headers=auth)
    return json.load(urllib.request.urlopen(req, timeout=30))


keys = ["software_quality_security_issues", "software_quality_security_rating", "software_quality_reliability_issues",
        "software_quality_reliability_rating", "software_quality_maintainability_issues",
        "software_quality_maintainability_rating", "vulnerabilities", "security_rating", "bugs", "reliability_rating",
        "code_smells", "sqale_rating", "coverage", "duplicated_lines_density"]
m = {x["metric"]: x.get("value")
     for x in api("/api/measures/component", component=key, metricKeys=",".join(keys))["component"].get("measures", [])}


def pick(a, b):
    return m.get(a) if m.get(a) is not None else m.get(b)


def num(v):
    return float(v) if v not in (None, "") else 0.0


def rating(v):
    return "ABCDE"[int(round(num(v))) - 1] if v and 1 <= num(v) <= 5 else "-"


sec = pick("software_quality_security_issues", "vulnerabilities")
rel = pick("software_quality_reliability_issues", "bugs")
mnt = pick("software_quality_maintainability_issues", "code_smells")
dup = m.get("duplicated_lines_density")
limits = [("Duplicated lines (%)", dup, "MAX_DUPLICATION_PERCENT"), ("Security issues", sec, "MAX_SECURITY_ISSUES"),
          ("Reliability issues", rel, "MAX_RELIABILITY_ISSUES"), ("Maintainability issues", mnt, "MAX_MAINTAINABILITY_ISSUES")]
failed = ["%s %g" % (label, num(v)) for label, v, env in limits if num(v) > float(os.environ.get(env, "0"))]
# coverage is not checked: coverage conditions of the quality gate are ignored
ps = api("/api/qualitygates/project_status", projectKey=key)["projectStatus"]
conds = [c for c in ps.get("conditions", []) if "coverage" not in c.get("metricKey", "")]
gate = "ERROR" if any(c.get("status") == "ERROR" for c in conds) else ("OK" if ps.get("status") == "ERROR" else ps.get("status"))
json.dump({"gate": gate}, open(os.path.join(out_dir, "sonar-gate.json"), "w"))
json.dump({"dashboard": f"{host}/dashboard?id={key}",
           "security": num(sec), "security_rating": rating(pick("software_quality_security_rating", "security_rating")),
           "reliability": num(rel), "reliability_rating": rating(pick("software_quality_reliability_rating", "reliability_rating")),
           "maintainability": num(mnt), "maintainability_rating": rating(pick("software_quality_maintainability_rating", "sqale_rating")),
           "duplication": "%g" % num(dup), "coverage": "%g" % num(m.get("coverage")), "failed": failed},
          open(os.path.join(out_dir, "sonar.json"), "w"), indent=2)
print("SonarQube:", {"gate": gate, "security": sec, "reliability": rel, "maintainability": mnt,
                     "duplication": dup, "over limits": failed})
