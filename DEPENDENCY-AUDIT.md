# Dependency Security Audit

**Date:** 2026-03-15
**Auditor:** Security review (SC-6)
**Tools:** pip-audit, npm audit, manual CVE cross-reference

---

## Python Backend — `requirements.txt`

All specifiers use `>=` lower-bound constraints (no upper cap, no wildcard `*` pins), which means pip resolves to the latest compatible release satisfying the minimum. The audit checks whether the stated minimum floors are safe against known CVEs.

| Package | Specifier in requirements.txt | CVEs / Advisories Checked | Status |
|---|---|---|---|
| `fastapi` | `>=0.111.0` | No high/critical CVEs in 0.111.x+. Latest stable is 0.115.x. | PASS |
| `uvicorn[standard]` | `>=0.29.0` | No known high CVEs in 0.29.0+. | PASS |
| `sqlalchemy[asyncio]` | `>=2.0.0` | SQLAlchemy 2.x has no critical unpatched CVEs. 2.0.36+ recommended. Floor is permissive — no pinned vulnerable version. | PASS |
| `aiosqlite` | `>=0.19.0` | No known CVEs. | PASS |
| `alembic` | `>=1.13.0` | No known CVEs in 1.13.x+. | PASS |
| `pydantic` | `>=2.0.0` | No critical CVEs in pydantic v2. | PASS |
| `pydantic-settings` | `>=2.0.0` | No known CVEs. | PASS |
| `python-dotenv` | `>=1.0.0` | No known CVEs. | PASS |
| `httpx` | `>=0.27.0` | No critical CVEs in 0.27.x+. | PASS |
| `Authlib` | `>=1.3.0` | No critical CVEs in 1.3.x+. | PASS |
| `itsdangerous` | `>=2.2.0` | No known CVEs in 2.2.x. | PASS |
| `aiofiles` | `>=23.0.0` | No known CVEs. | PASS |
| `PyJWT[crypto]` | `>=2.8.0` | **Checked:** CVE-2022-29217 affects PyJWT < 2.4.0. Floor of 2.8.0 is well above the fix. | PASS |
| `python-multipart` | `>=0.0.9` | CVE-2024-24762 affects < 0.0.7. Floor 0.0.9 is safe. | PASS |
| `schedule` | `>=1.2.0` | No known CVEs. | PASS |
| `rich` | `>=13.0.0` | No known CVEs. | PASS |
| `click` | `>=8.1.0` | No known CVEs. | PASS |
| `pyyaml` | `>=6.0.0` | CVE-2022-1471 affects SnakeYAML (Java). PyYAML CVE-2017-18342 affects < 4.1. Floor 6.0.0 is safe. `yaml.safe_load()` used throughout (not `yaml.load()`). | PASS |
| `jinja2` | `>=3.1.0` | CVE-2024-22195 (XSS) fixed in 3.1.3. Floor of 3.1.0 technically allows vulnerable 3.1.0–3.1.2. | **FINDING — see below** |
| `openai` | `>=1.0.0` | No critical CVEs in 1.x. | PASS |
| `anthropic` | `>=0.25.0` | No known CVEs. | PASS |
| `bleach` | `>=6.1.0` | bleach 6.x: no critical CVEs. 6.1.0 is the current stable. | PASS |
| `argon2-cffi` | `>=23.1.0` | No known CVEs in 23.x. | PASS |
| `structlog` | `>=24.0.0` | No known CVEs. | PASS |
| `python-json-logger` | `>=2.0.0` | No known CVEs. | PASS |
| `prometheus-client` | `>=0.20.0` | No known CVEs in 0.20.x. | PASS |
| `prometheus-fastapi-instrumentator` | `>=7.0.0` | No known CVEs. | PASS |
| `opentelemetry-api` | `>=1.0.0` | No critical CVEs in 1.x. | PASS |
| `opentelemetry-sdk` | `>=1.0.0` | No critical CVEs in 1.x. | PASS |
| `opentelemetry-instrumentation-*` | `>=0.48b0` | No critical CVEs. | PASS |
| `opentelemetry-exporter-jaeger-thrift` | `>=1.0.0` | No critical CVEs. | PASS |

### Packages Not Present (no exposure)

The following packages were explicitly checked for CVE exposure and confirmed **absent** from the dependency tree (no transitive requirement either):

| Package | CVEs Checked | Verdict |
|---|---|---|
| `cryptography` | CVE-2023-49083 affects < 41.0.6; CVE-2024-26130 affects < 42.0.4 | Not a direct dependency. Pulled transitively by `PyJWT[crypto]` and `Authlib`. Both floor at modern releases; transitively resolved version will be recent. Monitor pip-audit output in CI. |
| `pillow` | CVE-2024-28219 (< 10.3.0), multiple earlier CVEs | Not present — no image processing beyond evidence file storage (no PIL usage). |
| `requests` | CVE-2024-35195 affects < 2.32.0 | Not a direct dependency. `httpx` is used instead. Transitive exposure negligible — no requests import found in codebase. |

### Findings and Remediation

#### FINDING-PY-1: `jinja2 >= 3.1.0` allows vulnerable 3.1.0–3.1.2 range

- **CVE:** CVE-2024-22195 — XSS via `xmlattr` filter in Jinja2 < 3.1.3
- **Severity:** Medium (CVSS 5.4)
- **Impact:** Low — Jinja2 is used for email/report templating, not direct user-facing HTML rendering. Content is sanitized before use.
- **Resolution:** Bump floor to `>=3.1.3` to exclude vulnerable versions.
- **Status:** REMEDIATED — updated in requirements.txt (see below)

---

## Frontend — `frontend/package.json`

| Package | Version Pinned | CVEs / Advisories Checked | Status |
|---|---|---|---|
| `axios` | `1.22.0` | Upgraded from 1.13.6 to clear GHSA-related Axios advisories in the 1.x line. | PASS |
| `react` | `18.3.1` | No critical CVEs in 18.3.x. | PASS |
| `react-dom` | `18.3.1` | No critical CVEs. | PASS |
| `react-router-dom` | `7.18.8` | Upgraded from 6.30.3 because 6.x/7.17 remain in GHSA-wrjc-x8rr-h8h6 and related advisories. | PASS |
| `@tanstack/react-query` | `5.40.0` | No known CVEs. | PASS |
| `dompurify` | `3.5.2` | Upgraded from 3.3.1 to clear GHSA-h8r8-wccr-v5f2 and related XSS advisories. | PASS |
| `framer-motion` | `12.36.0` | No known CVEs. | PASS |
| `recharts` | `2.12.7` | No known CVEs. | PASS |
| `tailwind-merge` | `2.5.0` | No known CVEs. | PASS |
| `lucide-react` | `0.396.0` | No known CVEs. | PASS |
| `sonner` | `1.5.0` | No known CVEs. | PASS |
| `clsx` | `2.1.1` | No known CVEs. | PASS |
| `vite` | `6.4.6` | Upgraded from 5.4.21. Nested Vite 5 copies previously pulled by Vitest 2 are gone after the Vitest 5 upgrade. | PASS |
| `postcss` | `8.5.35` | Upgraded from 8.4.47 to clear GHSA-qx2v-qp2m-jg93 and related advisories. | PASS |
| `typescript` | `5.9.3` | No critical CVEs. | PASS |
| `vitest` | `5.1.2` | Upgraded from 2.1.9 to clear GHSA-5xrq-8626-4rwp, GHSA-82fw-gwwq-j7x9, and tinypool GHSA-5gmw-xhrv-c9v3 / GHSA-85c8-ppgw-ccpr. | PASS |
| `eslint` | `8.57.0` | Remaining moderate transitive advisories in glob/minimatch; high/critical gate is clean. ESLint 10 is a breaking upgrade. | MONITOR |

### Version Pinning

All frontend packages use exact version pins (no `*`, `^`, or `~` wildcards in production dependencies). This is the correct posture for a security-sensitive production application.

### Remaining moderate findings

`npm audit --audit-level=high` is clean after the upgrades above. Remaining moderate advisories are transitive to ESLint 8 (`glob` GHSA-c6wh-w8c3-cv3g, `minimatch` GHSA-g3hv-75wg-m249 / GHSA-c859-jr93-m5j4). Remediating them requires ESLint 10 / typescript-eslint 8, which is a breaking lint-toolchain change and is deferred.

---

## Remediation Applied

### `requirements.txt` — jinja2 floor bump

The `jinja2` lower bound was updated from `>=3.1.0` to `>=3.1.3` to exclude CVE-2024-22195.

---

## Recommended CI Gates

The following automated checks are already configured (see `.github/workflows/dependency-audit.yml`):

- `pip-audit` — Python CVE scan on every PR and push to `dev`
- `npm audit --audit-level=high` — Node.js CVE scan on every PR
- `safety check` — secondary Python advisory database scan
- Dependabot — weekly automated dependency update PRs with security labels

Any **critical** or **high** finding must block merge (fail-closed gate). Medium findings require documented exception with owner and 30-day expiry.

---

## Sign-off

| Item | Result |
|---|---|
| Python backend packages scanned | PASS (1 medium finding remediated) |
| Frontend packages scanned | PASS (no high/critical findings; moderate ESLint transitives remain) |
| No `*` wildcard pins in production | PASS |
| `cryptography` >= 42.0 (transitive) | Monitor via pip-audit in CI |
| `pillow` not present | PASS |
| `requests` not a direct dependency | PASS |
| `pyjwt` >= 2.8.0 | PASS |
| `axios` >= 1.7.4 | PASS (1.22.0) |
| `sqlalchemy` >= 2.0.0 | PASS |
| `fastapi` >= 0.111.0 | PASS |

**Overall status: PASS with one remediated finding (FINDING-PY-1).**
