# devsecops-templates

Shared security checks for every service. Service repos call these files; nothing is copied into them.

| Check | Tool |
|---|---|
| Code quality, duplication | SonarQube |
| Library vulnerabilities | Nexus (Sonatype OSS Index / Sonatype Guide) |
| SQL injection, formula (CSV) injection | Semgrep (+ custom rules in `semgrep/`) |
| Secret leaks | Gitleaks |
| Code, libraries, Dockerfile, Docker image | Aqua Trivy |
| One result table (log + Summary tab), pass / fail | `scripts/security_dashboard.py` |

## Important bugs report
Every service also gets `details/00-important-bugs.md`: the Critical, High and Medium findings of all checks in one
table. It is on the run page (GitHub: Summary, Azure: Extensions tab) and in the report artifact. Nothing to add
in the service repos.

## Files
- `azure/security-checks.yml`: Azure Pipelines step template
- `.github/workflows/security-scan.yml`: GitHub Actions reusable workflow
- `scripts/`: `ossindex_scan.py` (Nexus), `sonar_report.py`, `security_dashboard.py`
- `semgrep/`: custom rules (SQL injection, formula injection)

## Azure Pipelines: add to a service pipeline
```yaml
resources:
  repositories:
    - repository: devsecops
      type: github
      name: aetherixdot/devsecops-templates
      ref: refs/heads/main
      endpoint: aetherixdot

variables:
  - group: shared-security-keys      # OSSINDEX_USER, OSSINDEX_TOKEN (+ GH_PR_TOKEN if this repo is private)

steps:
  # ... build, tests, SonarQube ...
  - template: azure/security-checks.yml@devsecops
    parameters:
      serviceName: Orders
      serviceDir: orders-service
      imageName: orders-service
      semgrepRulesets: '--config p/java --config p/sql-injection'   # p/typescript --config p/react for JS/TS
```

## GitHub Actions: add to a service repo
```yaml
on: { push: { branches: [dev, 'feature/**'] }, pull_request: { branches: [dev, release] } }
jobs:
  security:
    uses: aetherixdot/devsecops-templates/.github/workflows/security-scan.yml@main
    with:
      service_dir: Frontend
      sonar_key: my-frontend
      ecosystem: npm            # or maven
    secrets: inherit
```
Repo secrets: `SONAR_HOST_URL`, `SONAR_TOKEN`, `OSSINDEX_USER`, `OSSINDEX_TOKEN` (`DEVSECOPS_TOKEN` if this repo is private).

## Accepting a Nexus finding (false positive / no fix yet)

Put a file `.security/nexus-ignore.txt` in the **service repo** (not here), one line per finding:

```
CVE-2026-12345  maven/org.example/lib@1.2.3  until=2027-03-31  # why it does not apply
```

- The library is written as on the dashboard; end it with `@*` for every version.
- After the `until=` date the finding fails the run again, so it gets reviewed.
- Ignored findings still show on the dashboard (as `IGNORED`, with the reason); they only stop failing the run.
