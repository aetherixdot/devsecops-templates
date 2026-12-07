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
      endpoint: github-aetherixdot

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
