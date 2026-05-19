# PipelineGuard

Real-time GitHub Actions CI/CD security auditor.

PipelineGuard scans any public GitHub repository's workflow files for critical security misconfigurations — returning severity-rated findings with line numbers, vulnerable code snippets, and remediation guidance.

Built by [Njiru Sankar](https://github.com/Jcapalot18) · [LinkedIn](https://linkedin.com/in/njirusankar)

---

## Why this exists

- 71% of GitHub Actions workflows are unpinned (mutable tags instead of immutable SHAs)
- CI/CD tokens account for 32% of all secrets exposed in public repositories (Verizon DBIR 2025)
- The tj-actions/changed-files compromise (CVE-2025-30066) affected 23,000+ repositories through a single unpinned action
- In March 2026, AI agents began autonomously hunting for and exploiting CI/CD misconfigurations at scale

Most teams have no automated way to catch these issues before they ship.

---

## What it detects

| Check | Severity | Description |
|-------|----------|-------------|
| pull_request_target + untrusted checkout | Critical | Most exploited Actions misconfiguration |
| Hardcoded secrets | Critical | API keys, tokens, AWS credentials in workflow files |
| Script injection | Critical | User-controlled inputs interpolated into shell commands |
| Unpinned actions | High | Mutable tag references vulnerable to tag-hijacking |
| Excessive permissions | High/Medium | Overly broad GITHUB_TOKEN permissions |
| Missing branch protection | High | No required reviews or status checks on default branch |
| Mutable Docker images | Medium | :latest tags that can change between runs |
| Secrets echoed to logs | High | Secret values printed to workflow output |

---

## Run locally

```bash
# Backend
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload

# Frontend
cd frontend
npm install
npm run dev
```

## API

```bash
curl -X POST http://localhost:8000/api/scan/repo \
  -H "Content-Type: application/json" \
  -d '{"owner": "actions", "repo": "toolkit"}'
```

---

## License

Apache 2.0
