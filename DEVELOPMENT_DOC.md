# Development & Engineering Specification
**Project:** 360° Cyber Protection, Managed SOC & AI-Driven Threat Intelligence Platform  
**Client:** Horizon Family Medical Group (`horizonfamilymedgroup.com`) — New York, NY  
**Compliance Scope:** HIPAA, NYDFS 23 NYCRR 500, CFAA & NY State Penal Code (passive defense only)  
**Document Purpose:** Living engineering blueprint defining what each of the 6 modules covers, what it will do, how AI-era defenses are integrated, and what we are building.

---

## 1. System Architecture Overview

The platform is a unified, AI-augmented security ecosystem designed to protect a New York healthcare organization without disrupting clinical or Electronic Health Record (EHR) operations.

```text
[Dark Web / Telegram / Paste / CT Logs] ──▶ [Module 1: AI CTI Engine] ──▶ Quantum Email + SMS Alerts
                                                                              │
[Endpoints / Rapid7 / DNS / Firewall]   ──▶ [Module 2: 360° SOC Hub] ◀────────┤
                                                    ▲                         │
[Exposed Legacy IP -> DMZ Honeypot]     ──▶ [Module 4: Deception Net] ────────┤
                                                    │                         ▼
[Outbound Network Gateways]             ──▶ [Module 5: Zero Trust Egress] ◀───┘ (Auto Blocklists)

[External/Internal Perimeter]           ──▶ [Module 3: Controlled VAPT] ──▶ Remediation Register
[horizonfamilymedgroup.com + Ross]      ──▶ [Module 6: SEO & Reputation] ──▶ Grade A + Maps Lift
```

---

## 2. Module-by-Module Breakdown

### Module 1: Custom NY Regional CTI & AI Brand Monitoring Platform
* **Priority & Timeline:** Immediate Critical Track — 10+ sources live in **72 hours**; full custom platform in **1 week**.
* **What It Covers:**
  * Dark web leak sites (`.onion`), Tor extortion portals, paste sites (Pastebin, Rentry, Ghostbin), underground forums (Breached, XSS, Exploit), Telegram threat channels, and public breach portals (HHS OCR, NYDFS/NY AG, CISA).
  * Regional monitoring across **all of New York State & NYC** (healthcare, finance, municipal, commercial) plus direct monitoring of Horizon’s domains, staff/executive emails, IP ranges, database signatures, and code leaks.
* **What It Will Do:**
  1. **Ingest & Normalize:** Continuously scrape and parse raw posts from 10+ adversarial sources.
  2. **NY Region Detection:** Identify NY-related attacks via location keywords (boroughs, cities, NY ZIPs, area codes), domain WHOIS/Geo-IP enrichment, and a NY healthcare/enterprise watchlist.
  3. **AI-Era Threat Triage:** Use an LLM pipeline to translate non-English forum posts, extract structured IOCs (IPs, domains, CVEs, hashes), filter false positives, and map vulnerabilities to Horizon’s stack.
  4. **Lookalike / AI-Phishing Detection:** Watch Certificate Transparency logs and newly registered domains for typosquats/impersonations of `horizonfamilymedgroup.com`.
  5. **Alerting & Delivery:**
     * **Daily Digest:** Automated briefing sent by **08:00 AM EST** to Horizon’s secure **Quantum email** address.
     * **Instant Critical Alerts:** Real-time SMS/out-of-band alerts + email with custom emergency code-word headers (*"Morse code" style indicators*) for high-severity NY healthcare or Horizon asset hits.
* **To Build:** Scraper/collector workers (clearnet, Telegram, Tor SOCKS5 adapter), NY geo-enrichment & LLM triage service, CT-log lookalike monitor, scheduler, SMTP/Quantum email dispatcher, and SMS webhook integration.

---

### Module 2: 24/7/365 Managed SOC Co-Monitoring & Unified 360° Dashboard
* **Priority & Timeline:** Operational kickoff **Week 1**; full dashboard integration by **end of January 2027**.
* **What It Covers:**
  * Continuous 3-shift (8-hour) human-led co-monitoring acting as an independent "second pair of eyes" alongside Horizon’s existing **Rapid7 SIEM/SOC** and internal overnight analysts.
  * Telemetry from endpoints, Windows Event Logs, Syslog, firewall state tables, DNS queries, and Rapid7 detection queues.
* **What It Will Do:**
  1. **Read-Only Telemetry Ingestion:** Collect logs via lightweight, non-disruptive read-only connectors without modifying production systems without written authorization.
  2. **AI-Assisted Correlation & Anomaly Detection:** Detect fast, automated AI-orchestrated lateral movement, credential abuse, and low-and-slow anomalies across Rapid7 + network telemetry.
  3. **Unified 360° Dashboard:** Single-pane-of-glass view showing live telemetry, ingress/egress anomalies, geo-threat map, categorized incident queues, and prescriptive step-by-step hardening commands.
  4. **SLA-Backed Escalation & Containment:**
     * **5-minute** executive notification after critical alert triage.
     * **15-minute** remote host isolation, firewall blocking, and forensic triage via pre-authorized IR playbooks.
* **To Build:** Read-only log forwarder agents/connectors (Rapid7, Syslog, Windows Event, DNS), event correlation & AI anomaly engine, 360° web dashboard UI, SLA countdown/escalation tracker, and IR playbook runner.

---

### Module 3: Controlled Vulnerability Assessment & Penetration Testing (VAPT)
* **Priority & Timeline:** Kickoff **1st week of January 2027**.
* **What It Covers:**
  * External and internal perimeter interfaces, cloud endpoints, VPN concentrators, routing appliances, and perimeter web servers.
* **What It Will Do:**
  1. **Non-Disruptive Testing:** Execute controlled vulnerability scans and penetration tests strictly inside pre-approved off-peak maintenance windows—zero impact on EHR, diagnostic devices, or patient workflows.
  2. **Actionable Reporting:** Produce a prioritized vulnerability register scored by **CVSS v3.1**, paired with reproducible Proof-of-Concept (PoC) evidence and line-by-line configuration fixes.
* **To Build:** Automated baseline perimeter scanner scripts, CVSS v3.1 vulnerability register & PoC tracker inside the 360° platform, and remediation verification workflow.

---

### Module 4: Deception Architecture (Honeypot & Trap Network)
* **Priority & Timeline:** Kickoff **1st week of January 2027**; production live by **end of January 2027**.
* **What It Covers:**
  * Horizon’s dark-web-exposed **legacy public IP** (remapped to an isolated DMZ trap subnet) while all real clinical apps, patient portals, and databases migrate to a **clean public IP range**.
* **What It Will Do:**
  1. **Realistic Medical Decoy Environment:** Simulate enterprise medical infrastructure (fake Active Directory, synthetic EHR/databases, exposed SSH, RDP, and DICOM simulators) on an isolated VLAN.
  2. **AI Bot & Attacker Absorption:** Trap automated AI vulnerability scanners, credential sprayers, and human intruders targeting the legacy IP.
  3. **Passive Canary & MITRE Mapping:** Embed non-destructive canary tracking tokens in decoy documents (capturing IP, geolocation, user-agent on open/exfiltration), map attacker TTPs to **MITRE ATT&CK**, and feed attacker IPs directly into production firewall blocklists.
  4. **Strict Legal Guardrails:** 100% passive and observational—zero "hack-back" or offensive counter-actions (CFAA & NY Penal Code compliant).
* **To Build:** Dockerized medical decoy services (SSH/RDP/DICOM/fake DB), passive canary token generator & callback listener, MITRE ATT&CK event mapper, and automated blocklist feed exporter to Module 2 & Module 5.

---

### Module 5: Zero Trust Data Exfiltration Control & Egress Guardrails
* **Priority & Timeline:** Deployment **January 2027** (Weeks 2–4).
* **What It Covers:**
  * Network- and transport-tier outbound traffic from all internal endpoints, medical servers, and local storage devices.
* **What It Will Do:**
  1. **Default `DENY ALL` Egress Policy:** Block all outbound traffic by default, allowing connections *only* to verified, whitelisted destinations (certified lab APIs, insurance clearinghouses, approved Microsoft/cloud tenants).
  2. **Real-Time Quarantine & Deep Inspection:** Automatically drop and freeze unauthorized outbound connections (rogue FTP, unknown TCP sockets, anomalous DNS tunneling, base64-encoded data over HTTP POST, unauthorized SSH tunnels).
  3. **Behavioral AI Anomaly Detection:** Flag subtle/low-and-slow AI-driven beaconing or data staging and route high-priority quarantine alerts to the 360° SOC dashboard for review/release.
* **To Build:** Egress policy manager & firewall rule generator (audit/learning mode → strict enforcement mode), DNS/HTTP/TCP behavioral exfiltration detector, and real-time quarantine alert workflow.

---

### Module 6: Website SEO Schema Remediation & Reputation Management
* **Priority & Timeline:** Parallel track — target resolution in **30 to 60 days**.
* **What It Covers:**
  * `horizonfamilymedgroup.com` (currently **Grade D** with 13+ structural errors) and Google Maps / local search profiles (~3.0 average rating).
* **What It Will Do:**
  1. **Technical SEO & JSON-LD Injection:** Fix all 13+ structural defects and inject valid `MedicalOrganization`, `MedicalBusiness`, and `LocalBusiness` JSON-LD schemas (physician specialties, multi-clinic geo-coordinates, service taxonomy, NY postal codes) to achieve **Grade A**.
  2. **Credential-Isolated Deployment:** Deliver pre-packaged, verified payloads via scheduled screen-share sessions or staging file dumps with external host **Ross** (zero root/cPanel credential sharing).
  3. **HIPAA-Safe Reputation Recovery:** Fix fragmented clinic mapping/routing tags and implement an ethical, HIPAA-compliant patient review workflow to lift ratings from ~3.0 toward regional benchmarks.
* **To Build:** Automated SEO/schema validator, JSON-LD payload generator for multi-clinic medical practices, deployment package for Ross, and HIPAA-compliant review request template/workflow.

---

## 3. Master Execution Roadmap

| Phase | Window | Key Deliverables |
| :--- | :--- | :--- |
| **Phase 1: Rapid CTI** | Days 1–3 | 10+ NY/dark-web feeds live, Quantum email digest + emergency "Morse code" SMS/alert test |
| **Phase 2: Maturation & Onboarding** | Days 4–7 | Full AI-enabled CTI app, read-only SOC log-forwarding with Caesar, initial SEO session with Ross |
| **Phase 3: Assessment & Design** | Jan 2027 (Wk 1) | Joint architecture workshop + controlled non-disruptive VAPT |
| **Phase 4: Active Defense & Zero Trust** | Jan 2027 (Wks 2–4) | Clean IP cutover, Honeypot live on legacy IP, Zero Trust egress enforcement, 360° dashboard unified |
| **Phase 5: Validation & Sign-Off** | End of Jan 2027 | Simulated egress violation, decoy interaction drill, 15-min IR trigger test, formal sign-off |

---

## 4. Open Engineering & Compliance Checkpoints (Before Production)
1. **HIPAA BAA & PHI Scrubbing:** Confirm Business Associate Agreement (BAA) and add PII/PHI masking on log forwarders before ingesting Windows/endpoint/DNS logs.
2. **Pre-Authorized IR Permissions:** Reconcile Module 2’s *read-only* connectors with the *15-minute remote isolation* SLA by defining pre-approved containment APIs/playbooks.
3. **Egress Audit Mode:** Run Module 5 in monitor-only/audit mode first and support FQDN/SNI rules for dynamic cloud endpoints (e.g., Microsoft 365, EHR APIs) before switching on `DENY ALL`.
4. **Commercial / SLA Alignment:** Verify the INR vs. USD billing tracks and staffing assumptions prior to Phase 5 sign-off.

---

## 5. Tech Stack, Hosting & Development Model

### 5.1 Recommended Tech Stack
| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Frontend (360° SOC & Portal)** | **Next.js (App Router, TypeScript)** + Tailwind CSS + shadcn/ui + Recharts/ECharts | Real-time 360° SOC dashboard, geo-threat map, incident queues, SEO/VAPT consoles |
| **Web Standards & Hardening** | `sitemap.xml`, `robots.txt` (strict disallow on `/api/`, `/soc/`, `/admin/`), JSON-LD, `CSP`, `HSTS`, `X-Frame-Options: DENY` | Enterprise web hygiene + Module 6 Grade A SEO & security headers |
| **Backend API & Real-Time** | **Python 3.12 + FastAPI** (REST + WebSockets) | High-speed async API, 5-min/15-min SLA timers, live SOC alert streaming |
| **Task Queue & Scheduling** | **Celery + Redis** (or Temporal) | 08:00 AM EST daily CTI digest, 24/7 scraper workers, automated IR playbooks |
| **AI & Threat Intelligence** | **LLM Triage Pipeline** (Gemini / OpenAI + local/VPC model option for PHI) | Multi-language dark-web translation, IOC extraction, behavioral anomaly detection |
| **Database & Telemetry** | **PostgreSQL + TimescaleDB** + **Redis** (+ ClickHouse/OpenSearch at scale) | Time-series logs, MITRE ATT&CK events, audit trails, rate limiting |
| **Deception & Egress** | **Dockerized Decoys** (SSH/RDP/DICOM/EHR) + **Suricata / Zeek / `nftables`** | Isolated honeypot trap network & packet-level `DENY ALL` egress enforcement |

### 5.2 Live Hosting Architecture (HIPAA & NYDFS 23 NYCRR 500 Grade)
* **Primary Cloud:** **AWS (`us-east-1`)** or **GCP (`us-east4`)** with a signed **BAA** (Business Associate Agreement) for low-latency New York coverage.
* **Network Isolation (3 Separate VPCs):**
  1. **Production SOC VPC:** Encrypted PostgreSQL/TimescaleDB (KMS), FastAPI backend, Next.js frontend (ECS/Cloud Run).
  2. **CTI Scraper Sandbox VPC:** Isolated Tor/Telegram/dark-web scraping workers with **zero direct access** to production databases (pushes sanitized JSON via one-way queue).
  3. **Honeypot DMZ VPC:** Hosts the legacy exposed IP trap subnet; strictly one-way telemetry push to the SOC.
* **Edge & Zero Trust Access:** **Cloudflare Enterprise / Zero Trust WAF** (mTLS, hardware MFA, IP allowlisting, DDoS protection) in front of all dashboards and APIs.

### 5.3 Development Model: Security-First Agile (DevSecOps)
* **Iterative Phased Sprints** aligned to the PRD (Sprint 0: Auth/Zero Trust Foundation → Sprint 1: Module 1 CTI → Sprint 2: Module 2 SOC → Sprint 3: Modules 4 & 5 → Sprint 4: Modules 3 & 6 → Sprint 5: Validation Drills).
* **Shift-Left Quality & Security Gates:** Every PR is automatically checked by **CodeRabbit** (AI review), **SonarQube** (SAST, secrets, code quality), and container/dependency scanning (**Trivy / Dependabot**).
* **Zero-Trust Coding Standards:** Strict RBAC, MFA, encrypted secrets (Vault/KMS), immutable audit logs, and PHI/PII scrubbing on ingested telemetry.

