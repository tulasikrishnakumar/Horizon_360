# Horizon 360° Cyber Protection, Managed SOC & Threat Intelligence Platform
## Complete User Manual, Dashboard Reference & Engineering Architecture Guide

**Prepared by:** Roblocksec LLP Engineering & Security Operations  
**Client Organization:** Horizon Family Medical Group (`horizonfamilymedgroup.com`) — New York, NY  
**Regulatory Alignment:** HIPAA, NYDFS 23 NYCRR 500, CFAA & NY State Penal Code (Passive Defense)  
**Threat Intelligence Alert Endpoint:** `alerts@quantumsol.net`

---

## Table of Contents
1. [Executive Overview](#1-executive-overview)
2. [Technology Stack & How It Was Built](#2-technology-stack--how-it-was-built)
3. [Real-Time Data Flow & Integration Architecture](#3-real-time-data-flow--integration-architecture)
4. [Authentication & Role-Based Access Control (RBAC)](#4-authentication--role-based-access-control-rbac)
5. [Dashboard-by-Dashboard User Manual](#5-dashboard-by-dashboard-user-manual)
   - [5.1 Module 1: NY Regional CTI & Brand Command Center](#51-module-1-ny-regional-cti--brand-command-center)
   - [5.2 Module 2: 24/7 Managed SOC & 360° Dashboard](#52-module-2-247-managed-soc--360-dashboard)
   - [5.3 Module 3: Controlled VAPT Register & Remediation](#53-module-3-controlled-vapt-register--remediation)
   - [5.4 Module 4: Deception Architecture & Canary Network](#54-module-4-deception-architecture--canary-network)
   - [5.5 Module 5: Zero Trust Data Exfiltration & Egress Guardrails](#55-module-5-zero-trust-data-exfiltration--egress-guardrails)
   - [5.6 Module 6: Website SEO Schema & Reputation Management](#56-module-6-website-seo-schema--reputation-management)
   - [5.7 RBAC Audit Trail (HIPAA & NYDFS Compliance)](#57-rbac-audit-trail-hipaa--nydfs-compliance)
6. [Complete API & Endpoint Reference](#6-complete-api--endpoint-reference)
7. [Deployment, Security Headers & Verification](#7-deployment-security-headers--verification)

---

## 1. Executive Overview

The **Horizon 360° Cyber Protection Platform** is a multi-module cybersecurity, threat intelligence, deception, and digital brand defense system engineered specifically for **Horizon Family Medical Group** in New York. It unifies six operational security tracks into a single, high-contrast command center:

1. **Module 1 — NY Regional CTI & Brand Monitoring:** Early-warning scraping across 11+ dark web, paste, Telegram, and public feeds with New York geo-matching, lookalike domain detection, **08:00 AM EST** daily digests to `alerts@quantumsol.net`, and instant **Morse-code priority** emergency alerts.
2. **Module 2 — 24/7/365 Managed SOC Co-Monitoring:** Three-shift human-led SOC operations acting as an independent second layer alongside Rapid7 SIEM, backed by **5-minute escalation** and **15-minute remote IR containment** SLAs.
3. **Module 3 — Controlled VAPT Register:** Non-disruptive external/internal vulnerability tracking scored by CVSS v3.1, scheduled inside Caesar-approved maintenance windows with reproducible PoCs and line-by-line fixes.
4. **Module 4 — Deception Architecture (Honeypot & Canary Network):** Isolates Horizon’s exposed legacy IP inside DMZ VLAN 99 with synthetic medical decoys (SSH, RDP, DICOM, Fake EHR) and passive canary tokens that feed live firewall blocklists.
5. **Module 5 — Zero Trust Egress Guardrails:** Default `DENY ALL` outbound network policy with FQDN-aware clinical allowlisting and real-time packet quarantine for DNS tunneling, base64-over-HTTP exfiltration, and rogue SSH tunnels.
6. **Module 6 — Website SEO Schema & Reputation Management:** Fixes structural defects on `horizonfamilymedgroup.com` (Grade D to Grade A) via `MedicalOrganization` / `LocalBusiness` JSON-LD payloads deployed through credential-isolated sessions with hosting provider Ross.

---

## 2. Technology Stack & How It Was Built

### 2.1 Technology Stack Summary

| Layer | Technology | Version / Standard | Purpose in Production |
| :--- | :--- | :--- | :--- |
| **Frontend Framework** | **Next.js (App Router)** + **React** | Next.js 15 / React 19 | Full-screen command center UI, SSR/static optimization, same-origin API proxy |
| **Language & Styling** | **TypeScript** + **Tailwind CSS v4** | Strict TypeScript | Type-safe component architecture, professional light theme (`Inter` & `JetBrains Mono`) |
| **Icons** | **Lucide React** | v0.460+ | Crisp vector iconography across navigation and telemetry cards |
| **Backend API** | **Python + FastAPI + Uvicorn** | Python 3.12 / FastAPI 0.115+ | High-throughput async REST API, Pydantic v2 validation, OpenAPI docs |
| **Database & ORM** | **SQLAlchemy 2.0 (Async)** + **PostgreSQL (`asyncpg`)** | PostgreSQL 16 (SQLite `aiosqlite` local fallback) | Persistent user accounts, RBAC roles, immutable HIPAA audit logs, threat records |
| **Authentication** | **PyJWT** + **PBKDF2-HMAC-SHA256** | 120,000 iterations + per-user random salt | Zero-trust Bearer token authentication and role-based endpoint guards |
| **Feed & Threat Parsing** | **httpx**, **feedparser**, **BeautifulSoup4** | Async HTTP/RSS/HTML | Live ingestion of RSS, CISA KEV, NYDFS, and dark-web Tor SOCKS5 sources |
| **Task Scheduling** | **APScheduler** | `America/New_York` timezone | Automated **08:00 AM EST** daily threat digest scheduling |
| **Containers & Proxy** | **Docker Compose** + **Cloudflare Tunnel (`cloudflared`)** | Postgres 16, Redis 7, Tor SOCKS5 | Isolated local/staging services and encrypted HTTPS demo/edge tunneling |
| **Automated Testing** | **Pytest** + **TypeScript Compiler (`tsc`)** | 16 backend unit/API tests | Continuous regression verification across all 6 modules and RBAC |

### 2.2 How the System Was Engineered
1. **API-First Modular Backend (`backend/app/`):**
   * **`core/config.py` & `core/security.py`:** Centralized Pydantic settings loading from `.env`, PHI/PII regex scrubbing (`redact_phi()` strips SSNs and MRNs before log storage), and `X-API-Key` validation for internal ingestion webhooks.
   * **`db/database.py` & `db/models.py`:** Async SQLAlchemy session factory supporting PostgreSQL (`postgresql+asyncpg://`) in production and zero-config SQLite (`sqlite+aiosqlite://`) in local development.
   * **`services/`:** Dedicated domain engines (`ny_detector.py`, `ai_triage.py`, `lookalike_monitor.py`, `alert_dispatcher.py`, `scraper_engine.py`, `soc_engine.py`, `vapt_engine.py`, `deception_engine.py`, `egress_engine.py`, `seo_engine.py`, `auth_service.py`) separating business logic cleanly from HTTP routing.
   * **`api/routes/`:** Versioned `/api/v1/*` routers with strict Pydantic request/response schemas.
2. **Hardened Full-Screen Frontend (`frontend/src/`):**
   * **`next.config.ts`:** Enforces `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`, plus a `/api/v1/:path*` reverse-proxy rewrite to the FastAPI backend.
   * **`app/robots.ts` & `app/sitemap.ts`:** Auto-generates `/robots.txt` (blocking `/api/`, `/soc/`, `/admin/`, `/internal/` from crawlers) and `/sitemap.xml`.
   * **Component Architecture:** Each module is isolated into its own client component (`SocPanel.tsx`, `VaptPanel.tsx`, `DeceptionPanel.tsx`, `EgressPanel.tsx`, `SeoPanel.tsx`, `AuditLogPanel.tsx`, `LoginScreen.tsx`) inside a full-width persistent navigation shell (`page.tsx`).

---

## 3. Real-Time Data Flow & Integration Architecture

```text
[11+ CTI Feeds: Tor .onion, Telegram, Paste, CISA, NYDFS]
        │  (Async httpx / feedparser / Tor SOCKS5)
        ▼
[PHI Redaction + NY Geo-Matcher + Triage Engine] ──▶ [alerts@quantumsol.net (08:00 AM EST & Instant SMS)]
        │
        ▼
[FastAPI Backend :8000] ◀── [Read-Only Connectors: Rapid7, WinEvent, Syslog, DNS, EDR]
        │               ◀── [DMZ VLAN 99 Honeypot & Passive Canary Callbacks]
        │               ◀── [Egress Packet Inspector (DNS / HTTP POST / SSH)]
        │
        ├──▶ [PostgreSQL / SQLAlchemy] (Users, RBAC, Immutable HIPAA Audit Logs)
        │
        ▼  (Same-Origin Proxy: /api/v1/*)
[Next.js Command Center :3000] ◀──▶ [Cloudflare Tunnel / Zero Trust WAF] ◀──▶ [Analysts & Executives]
```

### How Real-Time Connections Work
* **Same-Origin API Proxy:** All dashboard actions (`Run CTI Scan`, `Test Morse Alert`, `Escalate (5m SLA)`, `Execute 15m IR Containment`, `Simulate Canary Trigger`, `Confirm Drop / Caesar Release`) call `/api/v1/...` on the Next.js server, which proxies in real time to FastAPI (`127.0.0.1:8000`).
* **Live Feed & Telemetry Ingestion:**
  * **Module 1** fetches live security RSS feeds (e.g., BleepingComputer, CISA KEV) on demand via `POST /api/v1/cti/scan` and accepts real-time webhook pushes via `POST /api/v1/cti/ingest`.
  * **Module 2** ingests live log streams from Rapid7, Windows Event forwarders, Syslog, and DNS taps via `POST /api/v1/soc/ingest`, automatically scrubbing SSNs/MRNs and starting 5-minute/15-minute SLA countdowns.
  * **Module 4** receives passive canary callbacks (`POST /api/v1/deception/canary/trigger`) whenever a decoy document is opened or probed, immediately appending the attacker IP to `/api/v1/deception/blocklist`.
  * **Module 5** evaluates outbound flow metadata (`POST /api/v1/egress/inspect`) against the clinical allowlist and behavioral exfiltration signatures (DNS tunneling, base64-over-HTTP, rogue SSH).

---

## 4. Authentication & Role-Based Access Control (RBAC)

![Zero Trust RBAC Login Screen](docs/screenshots/01-login-screen.png)

### What It Does
Every user must authenticate via `POST /api/v1/auth/login` before accessing any module. Passwords are verified against PBKDF2-HMAC-SHA256 hashes stored in the `users` database table, and each login issues a signed JWT Bearer token while writing an immutable `LOGIN` record to `audit_logs`.

### Roles & Permissions

| Role | Seeded Account | Accessible Modules | Restricted Actions |
| :--- | :--- | :--- | :--- |
| **`admin`** | `roshan@roblocksec.com` | Modules 1–6 + **RBAC Audit Trail** | Full administrative access + user creation (`POST /api/v1/auth/users`) |
| **`soc_analyst`** | `analyst@roblocksec.com` | Modules 1–6 + **RBAC Audit Trail** | Cannot create/delete system users |
| **`client_exec`** | `caesar@horizonfamilymedgroup.com` | Modules 1–6 | **RBAC Audit Trail** is hidden in UI and blocked (`403 Forbidden`) at API |

---

## 5. Dashboard-by-Dashboard User Manual

### 5.1 Module 1: NY Regional CTI & Brand Command Center

![Module 1 NY Regional CTI Dashboard](docs/screenshots/02-module1-ny-cti.png)

#### What It Does
Provides continuous early-warning visibility across **11 monitored sources** (Tor extortion portals, underground forums, Pastebin/Rentry/Ghostbin, Telegram threat channels, CISA KEV, HHS OCR, NYDFS advisories, and Certificate Transparency logs).

#### Key Dashboard Controls & Real-Time Connections
* **KPI Strip (Top):** Shows live counts of **Active CTI Feeds**, **New York Regional Hits**, **Horizon Asset Hits** (`horizonfamilymedgroup.com`), and **Critical / Quantum Digest** items.
* **`New York Only` Filter:** Filters the feed to incidents matching New York geographic signals (NYC boroughs, NYS cities, NY ZIPs `100xx–149xx`, and NY area codes `212`, `718`, `917`, etc.).
* **`Run CTI Scan` Button:** Triggers `POST /api/v1/cti/scan` to pull live public feeds, run NY/sector classification, extract IOCs, and update the feed in real time.
* **`Test Morse Alert` Button:** Triggers `POST /api/v1/cti/alerts/test-emergency` to dispatch a live priority drill with the `MORSE-RED-HORIZON | [... --- ...] PRIORITY-ALPHA` header to **`alerts@quantumsol.net`** and configured SMS webhooks.
* **AI Phishing Lookalike Watch (Right Panel):** Evaluates typosquat/homoglyph variants of `horizonfamilymedgroup.com` and performs live DNS resolution checks (`LIVE` badge if a lookalike domain resolves).

---

### 5.2 Module 2: 24/7 Managed SOC & 360° Dashboard

![Module 2 24/7 Managed SOC Dashboard](docs/screenshots/03-module2-managed-soc.png)

#### What It Does
Acts as an independent **"second pair of eyes"** co-monitoring Horizon’s infrastructure 24/7/365 across three 8-hour EST shifts alongside Rapid7 InsightIDR.

#### Key Dashboard Controls & Real-Time Connections
* **Shift Rotation Cards (Top):** Displays Morning (`06:00–14:00 EST`), Evening (`14:00–22:00 EST`), and Overnight (`22:00–06:00 EST`) Tier 2/3 analyst coverage.
* **360° Incident Queue:** Lists correlated alerts with MITRE ATT&CK tactics, origin IP/geolocation, and pre-authorized **Prescriptive Hardening Commands** (`nftables` and PowerShell/EDR isolation commands).
* **`Escalate (5m SLA)` & `Execute 15m IR Containment` Buttons:** Call `/api/v1/soc/incidents/{id}/escalate` and `/api/v1/soc/incidents/{id}/contain` to record SLA-compliant executive escalation and host isolation.
* **Read-Only Telemetry Connectors (Right Panel):** Shows live event-per-minute rates from Rapid7 SIEM, Windows Event Logs, Border Gateway Syslog, Internal DNS Tap, and EDR Agents—strictly read-only to prevent unauthorized production changes.

---

### 5.3 Module 3: Controlled VAPT Register & Remediation

![Module 3 Controlled VAPT Dashboard](docs/screenshots/04-module3-vapt.png)

#### What It Does
Tracks external and internal Vulnerability Assessment and Penetration Testing (VAPT) findings without risking clinical or EHR uptime.

#### Key Dashboard Controls & Real-Time Connections
* **Approved Maintenance Windows (Top):** Displays off-peak testing windows approved by Caesar with explicit non-disruptive EHR safeguards.
* **CVSS v3.1 Vulnerability Register:** Lists findings sorted by CVSS score, including **Reproducible PoC** commands and **Line-by-Line Configuration Fixes**.
* **`Mark Patching` / `Verify Patched` Buttons:** Call `POST /api/v1/vapt/findings/{id}/status` to advance remediation state from `open` → `patching` → `verified_patched`.

---

### 5.4 Module 4: Deception Architecture & Canary Network

![Module 4 Deception Network Dashboard](docs/screenshots/05-module4-deception.png)

#### What It Does
Protects Horizon’s production EHR by migrating live clinical services to a clean IP range while routing the dark-web-exposed legacy IP into an isolated **DMZ Honeypot (VLAN 99)**.

#### Key Dashboard Controls & Real-Time Connections
* **Statutory Boundary Banner:** Enforces strictly passive, observational telemetry compliant with the CFAA and NY Penal Code (**zero hack-back**).
* **Honeypot Telemetry & MITRE ATT&CK Capture:** Displays real-time interactions against decoy services (SSH, RDP, DICOM, Fake EHR/SQL) and flags automated scanner fingerprints.
* **`Simulate Canary Trigger` Button:** Fires `POST /api/v1/deception/canary/trigger`, recording a passive tracking beacon and immediately adding the attacker’s IP to the **Auto-Exported Firewall Blocklist** (`/api/v1/deception/blocklist`).

---

### 5.5 Module 5: Zero Trust Data Exfiltration & Egress Guardrails

![Module 5 Zero Trust Egress Dashboard](docs/screenshots/06-module5-egress.png)

#### What It Does
Prevents ransomware data exfiltration and unauthorized Command-and-Control (C2) callbacks by enforcing a default **`DENY ALL`** outbound policy.

#### Key Dashboard Controls & Real-Time Connections
* **Enforcement Mode Toggle:** Switches in real time (`POST /api/v1/egress/mode`) between **`AUDIT / LEARNING MODE`** (logs unlisted FQDNs before cutover) and **`STRICT ENFORCEMENT`** (`DENY ALL` with packet-level quarantine).
* **Real-Time Exfiltration Quarantine Queue:** Captures covert exfiltration attempts (DNS tunneling, base64-over-HTTP POST, rogue outbound SSH) with **`Confirm Drop`** and **`Caesar Release`** actions (`POST /api/v1/egress/quarantine/{id}/action`).
* **Verified Egress Allowlist & Generated `nftables` Rules (Right Panel):** Lists authorized clinical destinations (Quest Diagnostics API, Availity Clearinghouse, Microsoft Cloud, Rapid7) and outputs ready-to-apply `nftables` firewall rules.

---

### 5.6 Module 6: Website SEO Schema & Reputation Management

![Module 6 SEO & Reputation Dashboard](docs/screenshots/07-module6-seo.png)

#### What It Does
Tracks technical remediation of `horizonfamilymedgroup.com` (from **Grade D** to **Grade A**) and Google Maps reputation recovery (`3.0 → 4.6`) while respecting external host Ross’s zero-credential-sharing policy.

#### Key Dashboard Controls & Real-Time Connections
* **Structural SEO & Schema Defects:** Tracks each defect and allows marking items **`Resolved`** via `POST /api/v1/seo/defects/{id}/resolve`, dynamically recalculating the domain health grade.
* **`Copy JSON-LD` Button:** Copies the validated `MedicalOrganization`, `MedicalBusiness`, and `LocalBusiness` JSON-LD payload for scheduled screen-share injection with Ross.
* **HIPAA Review Workflow Rules:** Documents strict non-PHI review solicitation guidelines.

---

### 5.7 RBAC Audit Trail (HIPAA & NYDFS Compliance)

![RBAC Audit Trail Dashboard](docs/screenshots/08-rbac-audit-trail.png)

#### What It Does
Restricted to `admin` and `soc_analyst` roles, this view queries `GET /api/v1/auth/audit-logs` from the SQLAlchemy/PostgreSQL database to display an immutable trail of user authentications, role assignments, and administrative actions for HIPAA and NYDFS 23 NYCRR 500 audits.

---

## 6. Complete API & Endpoint Reference

| Module | Method & Endpoint | Auth / Guard | Description |
| :--- | :--- | :--- | :--- |
| **Health** | `GET /api/v1/health` | Public | Service health & security header check |
| **Auth** | `POST /api/v1/auth/login` | Public | Issue JWT Bearer token & log audit event |
| **Auth** | `GET /api/v1/auth/me` | Bearer JWT | Return current authenticated user & role |
| **Auth** | `POST /api/v1/auth/users` | `admin` role | Create new RBAC user account |
| **Auth** | `GET /api/v1/auth/audit-logs` | `admin`, `soc_analyst` | Query persisted HIPAA audit trail |
| **M1 CTI** | `GET /api/v1/cti/sources` | Public/Auth | List 11+ monitored dark-web & public feeds |
| **M1 CTI** | `GET /api/v1/cti/threats` | Public/Auth | List triaged threats (`?ny_only=true`) |
| **M1 CTI** | `POST /api/v1/cti/scan` | `X-API-Key` | Run live CTI feed collection |
| **M1 CTI** | `POST /api/v1/cti/ingest` | `X-API-Key` | Ingest raw signal, scrub PHI & alert if critical |
| **M1 CTI** | `GET /api/v1/cti/lookalikes` | Public/Auth | Check typosquat/homoglyph DNS status |
| **M1 CTI** | `GET /api/v1/cti/digest/preview` | Public/Auth | Preview 08:00 AM EST Quantum email digest |
| **M1 CTI** | `POST /api/v1/cti/alerts/test-emergency` | `X-API-Key` | Fire Morse-code alert drill to `alerts@quantumsol.net` |
| **M2 SOC** | `GET /api/v1/soc/overview` | Public/Auth | 24/7 shift coverage & read-only connector metrics |
| **M2 SOC** | `GET /api/v1/soc/incidents` | Public/Auth | Active incident queue with 5m/15m SLA timers |
| **M2 SOC** | `POST /api/v1/soc/ingest` | `X-API-Key` | Ingest Rapid7/Syslog/DNS telemetry with PHI redaction |
| **M2 SOC** | `POST /api/v1/soc/incidents/{id}/escalate` | `X-API-Key` | Mark 5-minute executive escalation |
| **M2 SOC** | `POST /api/v1/soc/incidents/{id}/contain` | `X-API-Key` | Execute 15-minute IR containment |
| **M3 VAPT** | `GET /api/v1/vapt/windows` | Public/Auth | List Caesar-approved maintenance windows |
| **M3 VAPT** | `GET /api/v1/vapt/findings` | Public/Auth | List CVSS v3.1 findings & PoCs |
| **M3 VAPT** | `POST /api/v1/vapt/findings/{id}/status` | `X-API-Key` | Update remediation status |
| **M4 Deception** | `GET /api/v1/deception/overview` | Public/Auth | DMZ decoys, canary tokens & captured events |
| **M4 Deception** | `GET /api/v1/deception/blocklist` | Public/Auth | Export attacker IPs for perimeter firewalls |
| **M4 Deception** | `POST /api/v1/deception/canary/trigger` | `X-API-Key` | Record passive canary callback & blocklist IP |
| **M5 Egress** | `GET /api/v1/egress/overview` | Public/Auth | Egress policy, allowlist & `nftables` rules |
| **M5 Egress** | `POST /api/v1/egress/mode` | `X-API-Key` | Toggle `audit_learning` / `strict_deny_all` |
| **M5 Egress** | `POST /api/v1/egress/inspect` | `X-API-Key` | Inspect outbound flow for exfiltration signatures |
| **M5 Egress** | `POST /api/v1/egress/quarantine/{id}/action` | `X-API-Key` | Confirm Drop or Caesar Release |
| **M6 SEO** | `GET /api/v1/seo/overview` | Public/Auth | Domain grade, defects & JSON-LD payload |
| **M6 SEO** | `POST /api/v1/seo/defects/{id}/resolve` | `X-API-Key` | Mark structural SEO defect resolved |

---

## 7. Deployment, Security Headers & Verification

### 7.1 HTTP Security Headers Enforced
* **Frontend (`next.config.ts`):** `Strict-Transport-Security`, `Content-Security-Policy` (`frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`.
* **Backend (`main.py`):** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`.

### 7.2 Local & Demo Runbook
```powershell
# 1. Start PostgreSQL & Redis (optional for full DB/queue stack)
docker compose up -d postgres redis

# 2. Start Backend API (Port 8000)
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000

# 3. Start Frontend Command Center (Port 3000)
cd frontend
npm run dev

# 4. Optional: Expose HTTPS Demo via Cloudflare Tunnel
cloudflared tunnel --url http://localhost:3000
```

### 7.3 Automated Verification
* **Backend Test Suite (`pytest -v`):** 16/16 automated tests passing across `test_auth_db.py`, `test_cti.py`, `test_soc.py`, `test_vapt.py`, `test_deception.py`, and `test_egress_seo.py`.
* **Frontend Type Check (`tsc --noEmit`):** 0 TypeScript errors.
