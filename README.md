# Horizon Family Medical Group — 360° Cyber Protection & NY CTI Platform

Enterprise cybersecurity platform implementing the 6-module architecture defined in [DEVELOPMENT_DOC.md](DEVELOPMENT_DOC.md):
- **Module 1 (Implemented):** NY Regional CTI Scraper, AI Semantic Triage, Lookalike Domain Monitor, Quantum Email Daily Digest (08:00 AM EST), and Emergency "Morse Code" Alert Trigger.
- **Modules 2–6:** 360° SOC Dashboard, Controlled VAPT Register, Honeypot Deception Telemetry, Zero Trust Egress Guardrails, and SEO Schema/Reputation Toolkit.

## Quick Start (Local Development)

### 1. Start Infrastructure (Optional for Postgres/Redis)
```bash
docker compose up -d postgres redis
# To enable Tor SOCKS5 proxy for .onion scraping:
docker compose --profile darkweb up -d
```

### 2. Backend (FastAPI + Python 3.12)
```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 3. Frontend (Next.js + TypeScript)
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000` for the 360° CTI & SOC Command Center.
