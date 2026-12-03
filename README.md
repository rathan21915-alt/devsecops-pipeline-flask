# devsecops-pipeline-flask

A small Flask notes API built with secure-coding controls, plus a **GitHub Actions DevSecOps pipeline** that runs secrets scanning, SAST, SCA, SBOM generation, container scanning and DAST on every pull request.

> **Portfolio project.** Independently written with synthetic data; it contains no employer or client code, data, or configuration. Developed with AI-assisted coding.

## Business problem

Security findings are cheapest to fix before merge. This repo shows how to put the main AppSec controls into a developer's normal pull-request flow, with clear pass/fail gates, so security does not depend on a quarterly scan.

## Pipeline

```mermaid
flowchart LR
  PR[Pull request] --> T[Unit + security tests<br/>pytest, ruff S rules]
  PR --> GL[Secrets scan<br/>Gitleaks]
  PR --> SG[SAST<br/>Semgrep OWASP Top 10]
  PR --> SC[SCA + SBOM<br/>pip-audit, CycloneDX]
  T & SG & SC --> B[Docker build]
  B --> TV[Container scan<br/>Trivy HIGH/CRITICAL]
  TV --> Z[DAST<br/>OWASP ZAP baseline]
```

| Stage | Tool | Fails the build when |
|---|---|---|
| Secrets | Gitleaks | any secret pattern in git history |
| SAST | Semgrep (`p/owasp-top-ten`, `p/python`, `p/flask`) | any blocking finding |
| SCA | pip-audit | a dependency has a known vulnerability |
| SBOM | CycloneDX | (artifact only) |
| Container | Trivy | HIGH/CRITICAL vulnerability with an available fix |
| DAST | OWASP ZAP baseline | report uploaded as an artifact (informational, `-I`) |

The gates caught real issues while this repo was being built:

- **pip-audit** flagged a published advisory against the first Flask version pinned; the pin was bumped before the first commit.
- **Semgrep** failed the first pipeline run with 10 `github-actions-mutable-action-tag` findings: actions referenced by tag (`@v5`) can be silently repointed, as happened in past supply-chain compromises. Every action is now pinned to a full commit SHA, with the version in a comment.
- **Trivy** then failed the image on a HIGH-severity CVE in `libzstd1` from the Debian base image that already had a fixed package. The Dockerfile now applies OS security updates at build time.

## Secure-coding controls in the app

| Risk (OWASP) | Control | Test |
|---|---|---|
| A03 Injection | Parameterized SQL only | `test_sql_injection_payload_is_inert` |
| API1 Broken Object Level Authorization | Queries filter by owner; 404 instead of 403 | `test_bola_prevented` |
| A07 Identification & Authentication | PBKDF2-SHA256 (600k iterations), constant-time compare, 12-char minimum | `test_password_hashing_roundtrip` |
| A05 Security Misconfiguration | CSP, HSTS, X-Frame-Options, nosniff, no-store and more on every response | `test_security_headers_present` |
| A04 Insecure Design / DoS | Input length limits, 16 KB request cap | `test_input_length_validation`, `test_oversized_payload_rejected` |
| A09 Logging | Failed logins logged without the submitted password | code review |
| Container hardening | Non-root user, slim base image, healthcheck | Trivy |

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
ruff check .
pip-audit -r requirements.txt

docker build -t notes-api .
docker run -p 8000:8000 notes-api
curl -s localhost:8000/health
```

Example session:

```bash
curl -s -XPOST localhost:8000/register -H 'Content-Type: application/json' \
  -d '{"username":"demo","password":"use-a-long-passphrase"}'
TOKEN=$(curl -s -XPOST localhost:8000/login -H 'Content-Type: application/json' \
  -d '{"username":"demo","password":"use-a-long-passphrase"}' | python -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s -XPOST localhost:8000/notes -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"title":"hello"}'
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `NOTES_DB` | `:memory:` | SQLite path. No secrets are required to run the demo. |

## Limitations

- Tokens are held in memory for the demo. A production service would use an identity provider (OIDC) with short-lived signed tokens.
- SQLite and a single process are for demonstration only.
- The ZAP job runs a passive baseline scan; an authenticated API scan using an OpenAPI spec is the next step.

## Next steps

OpenAPI spec + authenticated ZAP API scan · CodeQL alongside Semgrep · signed images with Sigstore cosign · SLSA provenance · Dependabot.

## License

MIT
