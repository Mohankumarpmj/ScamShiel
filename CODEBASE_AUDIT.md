# ScamShield Codebase Audit

**Audit Date:** 2026-12-08  
**Repository:** `d:\ScamShield`  
**Scope:** Full-stack audit covering FastAPI backend, ML/NLP & heuristic engines, SQLAlchemy data layer, React/Vite frontend, Telegram bot, Chrome Manifest V3 extension, Docker/CI/CD, and test coverage.

---

## 1. Executive Summary

ScamShield implements an end-to-end, multi-modal anti-scam platform correlating URLs, domains, UPI VPAs, phone numbers, message text, OCR screenshots, and QR payloads into an explainable 0–100 risk score.

- **Overall Readiness:** **Strong MVP / Academic & Prototype Grade** — all core modules are implemented, wired together, and verified locally (`17/17` backend tests passing, `0` Ruff lint errors, Vite production build succeeding).
- **Primary Gaps for Production:** Production secret/seed enforcement, Redis-backed rate limiting across workers, Alembic migrations, Nginx security headers/TLS, expanded NLP training corpus, and frontend/extension automated tests.

---

## 2. Codebase Inventory

| Layer | Directory | Key Files | Purpose |
|---|---|---|---|
| **Backend API & Core** | `backend/app/` | `main.py`, `core/config.py`, `core/security.py`, `core/rate_limit.py` | FastAPI app, JWT/RBAC, rate limiting, metrics, headers |
| **API Routers (v1)** | `backend/app/api/v1/` | `auth.py`, `analyze.py`, `reports.py`, `indicators.py`, `moderation.py`, `stats.py`, `extension.py`, `telegram.py` | 8 domain routers + `/api/v1/router.py` |
| **Intelligence Services** | `backend/app/services/` | `url_analyzer.py`, `upi_phone_analyzer.py`, `nlp_classifier.py`, `ocr_qr_service.py`, `threat_feed.py`, `correlation_engine.py`, `risk_engine.py`, `analysis_service.py`, `report_service.py` | Detection pipelines, weighted scoring, community moderation |
| **Database & Data** | `backend/app/db/`, `backend/data/` | `database.py`, `models.py`, `seed.py`, `scam_dataset.csv` | 11 SQLAlchemy ORM tables, seeding, 80-sample NLP dataset |
| **Backend Tests & Eval** | `backend/tests/`, `backend/scripts/` | `conftest.py`, `test_api.py`, `test_nlp_classifier.py`, `test_ocr_qr.py`, `test_risk_engine.py`, `test_url_analyzer.py`, `evaluate_model.py` | Unit, integration, and benchmark evaluation |
| **Frontend Dashboard** | `frontend/src/` | `App.jsx`, `api/client.js`, 7 components (`AnalyzerPanel`, `RiskGauge`, `ReportsFeedPanel`, `PlacementBulkPanel`, `AwarenessStatsPanel`, `ModerationPanel`, `AuthModal`) | React 19 + Vite 8 + Tailwind v4 SPA |
| **Telegram Bot** | `telegram-bot/` | `bot.py`, `requirements.txt`, `Dockerfile` | `python-telegram-bot` polling client (`/start`, `/help`, `/check`, text & photo) |
| **Browser Extension** | `browser-extension/` | `manifest.json`, `background.js`, `content.js`, `popup.html`, `popup.js` | Chrome Manifest V3 real-time URL scanner & banner |
| **DevSecOps & Docs** | Root, `monitoring/`, `docs/`, `.github/workflows/` | `docker-compose.yml`, `ci.yml`, `prometheus.yml`, `architecture.md`, `security.md`, `README.md` | Containers, CI/CD (Ruff, Bandit, Gitleaks, Trivy), monitoring |

---

## 3. Verified Quality & Benchmark Snapshot

All checks below were executed directly against the current workspace:

| Check | Command | Observed Result |
|---|---|---|
| **Static Linting** | `ruff check app tests` | **Passed** (`All checks passed!`) |
| **Backend Test Suite** | `pytest tests -v` | **17 / 17 Passed** in `7.29s` |
| **Frontend Build** | `npm run build` (`vite build`) | **Passed** in `414ms` (`dist/assets/index-*.js` 251.93 kB) |
| **NLP 5-Fold CV (`evaluate_model.py`)** | `python scripts/evaluate_model.py` | Precision `0.8065`, Recall `1.0`, F1 `0.8929`, Accuracy `0.85` (`pure-python-tfidf-nb`, 80 samples) |
| **Zero-Day Benchmark (`evaluate_model.py`)** | `python scripts/evaluate_model.py` | Blocklist-only: `0/5` (`0.0%`); ScamShield: `5/5` (`100.0%`), avg latency `1.29 ms` |

---

## 4. Security & Privacy Controls Already Implemented

1. **No Server-Side Request Forgery (SSRF) on Submitted URLs**: [url_analyzer.py](file:///d:/ScamShield/backend/app/services/url_analyzer.py) inspects URL structure, homoglyphs, punycode, TLDs, and local threat feeds without fetching arbitrary user-submitted URLs.
2. **Password Hashing & RBAC**: [security.py](file:///d:/ScamShield/backend/app/core/security.py) hashes passwords via `bcrypt` (truncated safely to 72 UTF-8 bytes) and enforces role checks (`USER`, `MODERATOR`, `ADMIN`) via `require_roles`.
3. **Reporter Pseudonymization & Defamation Safeguards**: [security.py](file:///d:/ScamShield/backend/app/core/security.py#L36-L40) and [report_service.py](file:///d:/ScamShield/backend/app/services/report_service.py#L131-L157) hash reporter identifiers into `anon-*` tags, reject duplicate reports within 24 hours (`409 Conflict`), label unverified submissions cautiously (`reported` / `under_review`), and provide a dispute workflow (`/reports/{id}/dispute`).
4. **HTTP Security Headers**: [main.py](file:///d:/ScamShield/backend/app/main.py#L75-L79) attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy`.
5. **XSS Mitigation in Chrome Extension**: [content.js](file:///d:/ScamShield/browser-extension/content.js#L63-L68) escapes dynamic fields with `escapeHtml()` before injecting the warning banner DOM.
6. **Upload Size & Format Validation**: [analyze.py](file:///d:/ScamShield/backend/app/api/v1/analyze.py#L84-L98) restricts `/analyze/image` uploads to `PNG/JPEG/WEBP/BMP` and `<= 5 MB`.

---

## 5. Audit Findings & Remediation Roadmap

### High Severity

#### [HIGH-1] Default Secrets & Auto-Seeded Demo Credentials Active by Default
- **Locations:**
  - [config.py](file:///d:/ScamShield/backend/app/core/config.py#L23-L39) (`JWT_SECRET`, `TELEGRAM_WEBHOOK_SECRET`)
  - [seed.py](file:///d:/ScamShield/backend/app/db/seed.py#L46-L69) (`student@scamshield.in`, `moderator@scamshield.in`, `admin@scamshield.in` with known passwords)
  - [docker-compose.yml](file:///d:/ScamShield/docker-compose.yml#L26-L29) (fallback default secrets & DB password)
- **Risk:** If deployed with `ENVIRONMENT=production` without overriding env vars, attackers can forge JWT tokens (`HS256`), bypass webhook auth, or log into seeded `admin` / `moderator` accounts.
- **Recommendation:**
  - Add a startup validation check in `config.py` / `main.py` that raises a fatal `RuntimeError` when `ENVIRONMENT == "production"` and `JWT_SECRET` or `TELEGRAM_WEBHOOK_SECRET` still equals a dev placeholder.
  - Guard `seed_database()` so demo users are only created when `ENVIRONMENT == "development"`.

#### [HIGH-2] Permissive CORS Regex Combined with `allow_credentials=True`
- **Location:** [main.py](file:///d:/ScamShield/backend/app/main.py#L55-L62) (`allow_origin_regex=r"chrome-extension://.*"`, `allow_credentials=True`)
- **Risk:** Allowing any arbitrary `chrome-extension://*` origin alongside `allow_credentials=True` permits any third-party browser extension installed by a user to make credentialed cross-origin calls to the API.
- **Recommendation:** Remove `"chrome-extension://*"` from `allow_origins` and restrict `allow_origin_regex` to explicit published extension ID(s), or set `allow_credentials=False` since `/api/v1/extension/check` is unauthenticated and Bearer tokens do not rely on cookies.

---

### Medium Severity

#### [MEDIUM-1] In-Memory Rate Limiter & Metrics Not Multi-Worker Safe
- **Locations:**
  - [rate_limit.py](file:///d:/ScamShield/backend/app/core/rate_limit.py#L14-L49)
  - [main.py](file:///d:/ScamShield/backend/app/main.py#L22-L23)
  - [docker-compose.yml](file:///d:/ScamShield/docker-compose.yml#L16-L19) (Redis provisioned but unused by backend)
- **Risk:** State stored in Python `deque`/`Counter` objects is isolated per worker process and resets on restart. Furthermore, `request.client.host` reflects the Nginx/load-balancer IP behind a reverse proxy rather than the client IP.
- **Recommendation:** Back `SlidingWindowRateLimiter` with Redis (`INCR` + `EXPIRE`), parse trusted proxy headers safely, and replace `_REQUEST_COUNT` with `prometheus_client` multiprocess metrics or expose `/metrics` on an internal network only.

#### [MEDIUM-2] Unauthenticated `/metrics` Endpoint Exposed Publicly
- **Location:** [main.py](file:///d:/ScamShield/backend/app/main.py#L107-L126)
- **Risk:** Exposes request paths, HTTP status counts, and internal feed counts to unauthenticated external callers.
- **Recommendation:** Restrict `/metrics` via internal Docker network routing (do not proxy `/metrics` through Nginx) or require a bearer/metrics scrape token.

#### [MEDIUM-3] Missing Nginx Security Headers & Production TLS Configuration
- **Location:** [nginx.conf](file:///d:/ScamShield/frontend/nginx.conf#L1-L24)
- **Risk:** Static SPA responses served by Nginx lack `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options` headers.
- **Recommendation:** Add hardened response headers in `nginx.conf` and terminate TLS (HTTPS) via reverse proxy/ingress in production (required for Telegram webhooks and Chrome Extension production permissions).

#### [MEDIUM-4] Schema Management Uses `create_all()` Instead of Alembic Migrations
- **Location:** [main.py](file:///d:/ScamShield/backend/app/main.py#L28) (`Base.metadata.create_all(bind=engine)`)
- **Risk:** `alembic` is listed in `requirements.txt`, but no `alembic/` migration directory or `alembic.ini` exists. `create_all()` cannot alter columns or add indexes on existing production tables.
- **Recommendation:** Initialize Alembic (`alembic init alembic`), generate an initial baseline migration, and execute `alembic upgrade head` in container startup / CI deploy steps.

#### [MEDIUM-5] Offline/Local Runtime Fallback vs. Full Production Dependencies
- **Locations:**
  - [nlp_classifier.py](file:///d:/ScamShield/backend/app/services/nlp_classifier.py#L12-L27) (falls back from `scikit-learn` to `PurePythonTfidfClassifier`)
  - [url_analyzer.py](file:///d:/ScamShield/backend/app/services/url_analyzer.py#L12-L25) (falls back from `rapidfuzz` to `difflib`; `ENABLE_LIVE_WHOIS=False` by default)
  - [ocr_qr_service.py](file:///d:/ScamShield/backend/app/services/ocr_qr_service.py#L10-L28) (requires native `tesseract-ocr` and `libzbar0` binaries)
- **Risk:** Local Windows runs without native OCR/ZBar binaries or `scikit-learn` wheels skip image OCR/QR decoding and use the fallback classifier.
- **Recommendation:** Run full deployments via [backend/Dockerfile](file:///d:/ScamShield/backend/Dockerfile) (which installs `tesseract-ocr`, `libzbar0`, and `requirements.txt`) or document native Windows installers for Tesseract/ZBar.

---

### Low Severity & Technical Debt

#### [LOW-1] Empty `TELEGRAM_WEBHOOK_SECRET` Disables Header Check
- **Location:** [telegram.py](file:///d:/ScamShield/backend/app/api/v1/telegram.py#L48)
- **Issue:** `if settings.TELEGRAM_WEBHOOK_SECRET and secret_header != settings.TELEGRAM_WEBHOOK_SECRET:` silently bypasses authentication if `TELEGRAM_WEBHOOK_SECRET` is set to an empty string `""`.
- **Recommendation:** Always reject webhook requests with `503` or `403` when `TELEGRAM_WEBHOOK_SECRET` is unset/empty outside local tests.

#### [LOW-2] Unescaped Markdown in Telegram Bot Replies
- **Locations:** [telegram.py](file:///d:/ScamShield/backend/app/api/v1/telegram.py#L31-L39), [bot.py](file:///d:/ScamShield/telegram-bot/bot.py#L44-L55)
- **Issue:** `ParseMode.MARKDOWN` fails in Telegram API if extracted domain names, verdicts, or signals contain unmatched `_`, `*`, or `[` characters.
- **Recommendation:** Switch to `ParseMode.HTML` (with `html.escape()`) or `MarkdownV2` with proper escaping.

#### [LOW-3] Small Curated NLP Dataset (80 Rows)
- **Location:** [scam_dataset.csv](file:///d:/ScamShield/backend/data/scam_dataset.csv)
- **Issue:** While 5-fold cross-validation achieves `0.8929` F1 on the 80 curated rows, real-world SMS/WhatsApp traffic includes Hinglish, regional transliterations, obfuscated spellings, and adversarial phrasing.
- **Recommendation:** Expand `scam_dataset.csv` with public SMS spam/phishing corpora and anonymized verified community reports, and add `ROC-AUC` + calibration evaluation in `scikit-learn` mode.

#### [LOW-4] Missing Automated Frontend & Extension Tests
- **Locations:** `frontend/`, `browser-extension/`, `telegram-bot/`
- **Issue:** Only `backend/tests/` has automated test coverage (`17` tests). Note also that `rate_limiter` is bypassed when `ENVIRONMENT == "test"`, so rate-limiting HTTP `429` behavior itself has no dedicated test.
- **Recommendation:** Add Vitest + React Testing Library specs for core UI components, a unit test verifying `SlidingWindowRateLimiter` triggers `429`, and unit tests for `telegram-bot/bot.py` formatting/handlers.

#### [LOW-5] Local Artifact Hygiene
- **Location:** `backend/scamshield.db` (`184,320 bytes`)
- **Issue:** Local runtime SQLite file exists in `backend/` (already ignored by `.gitignore`, but ensure it is never force-committed).

---

## 6. Prioritized Next Actions

1. **Immediate (Before Any Public Hosting):** Enforce non-default `JWT_SECRET` & `TELEGRAM_WEBHOOK_SECRET` in `production`, disable demo user seeding in `production`, and tighten CORS `chrome-extension://` configuration.
2. **Short-Term:** Add Alembic migrations (`alembic/`), connect `rate_limit.py` to Redis, add Nginx security headers, and switch Telegram formatting to escaped HTML.
3. **Medium-Term:** Expand `scam_dataset.csv` with larger real-world corpora, add rate-limit & Telegram bot tests, and add Vitest frontend component tests to `.github/workflows/ci.yml`.

