# ScamShield: Multi-Modal Phishing, Fake-Job, and UPI-Scam Detection Platform

ScamShield is a community-driven, multi-modal scam detection and awareness platform tailored for Indian students, job seekers, placement cells, and everyday UPI users. It correlates suspicious **URLs, UPI IDs, phone numbers, message text, screenshots (OCR), and QR codes** into an explainable **0–100 risk score**.

## Repository Layout

- `backend/` — FastAPI REST API, SQLAlchemy models, URL/WHOIS & typosquatting engine, TF-IDF NLP classifier, OCR/QR extractor, OpenPhish/URLhaus threat feeds, cross-entity correlation, moderation/dispute workflow, Prometheus `/metrics`, and pytest suite.
- `frontend/` — React + Vite + Tailwind CSS dashboard (Multi-Modal Scanner, Community Reports & Search, Placement-Cell Bulk Screening, Awareness & Trends, Moderation & Audit Logs).
- `telegram-bot/` — `python-telegram-bot` client supporting `/check`, forwarded messages, and photo/QR uploads.
- `browser-extension/` — Chrome Manifest V3 extension warning users on risky websites.
- `monitoring/` — Prometheus scrape config for Grafana dashboards.
- `.github/workflows/ci.yml` — Automated linting (Ruff), SAST (Bandit), pytest, frontend build, Gitleaks secret scan, and Trivy scan.

## Quick Start (Local Development)

### 1. Backend API
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
- Swagger UI: `http://127.0.0.1:8000/docs`
- Demo accounts (seeded automatically in dev):
  - Student: `student@scamshield.in` / `Student@123`
  - Moderator: `moderator@scamshield.in` / `Moderator@123`
  - Admin: `admin@scamshield.in` / `Admin@1234`

### 2. React Dashboard
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

### 3. Docker Compose (Full Stack)
```bash
docker compose up --build
```
Optional profiles:
- Telegram bot: `docker compose --profile bot up --build`
- Prometheus + Grafana: `docker compose --profile monitoring up --build`

### 4. Chrome Extension (Manifest V3)
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `browser-extension/`.
3. Ensure the backend is running at `http://127.0.0.1:8000`.

### 5. Run Tests & Model Evaluation
```bash
cd backend
pytest tests -v
python scripts/evaluate_model.py
```

