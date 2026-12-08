# ScamShield System Architecture

## Layered Design
- **Presentation Layer**:
  - React + Vite + Tailwind CSS Dashboard (`frontend/`)
  - Telegram Bot Client (`telegram-bot/bot.py`) supporting `/check`, forwarded text, and screenshot/QR uploads
  - Chrome Manifest V3 Extension (`browser-extension/`) querying `/api/v1/extension/check`
- **API Layer**: FastAPI (`backend/app/main.py`) with JWT authentication, RBAC (`user`, `moderator`, `admin`), sliding-window rate limiting, and security headers.
- **Intelligence Layer**:
  - `url_analyzer.py`: URL normalization, TLD/subdomain/punycode checks, brand typosquatting, and WHOIS age heuristics ($D$).
  - `threat_feed.py`: OpenPhish and URLhaus feed caching and matching ($F$).
  - `nlp_classifier.py`: TF-IDF + supervised classifier trained on Indian scam-message patterns ($N$).
  - `ocr_qr_service.py`: `pytesseract` OCR and `pyzbar` QR URI extraction ($Q$).
  - `correlation_engine.py`: Time-decayed community score ($C$) and cross-entity campaign linking ($M$).
  - `risk_engine.py`: Weighted multi-modal scoring ($R_{\text{final}} \in [0, 100]$) and explainable signal breakdown.
- **Data Layer**: SQLAlchemy ORM (`User`, `Indicator`, `IndicatorLink`, `Report`, `ScanResult`, `RiskSignal`, `Vote`, `ModerationAction`, `Dispute`, `ThreatFeed`, `AuditLog`) supporting PostgreSQL in Docker/production and SQLite for local dev.

