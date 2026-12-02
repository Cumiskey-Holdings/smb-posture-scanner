# SMB External Security Posture Scanner (MVP)

A lightweight, passive external security scanner built for small businesses and indie teams. Enter a public domain to audit email authentication, SSL/TLS health, web security headers, and DNS hygiene—generating an actionable, plain-English **Security Report Card**.

> **Project Status:** Pre-commercial R&D MVP (`v0.1.0-alpha`)  
> **Scope Guardrail:** Strictly passive, non-intrusive public DNS/TLS/HTTP inspection for SMB and personal domains. Zero scanning of `.gov`, `.mil`, or critical-infrastructure domains.

---

## Core Features (v1 Scope)

* **Email Spoofing Protection (`WBS 1.1`):** Validates `SPF` syntax/lookup limits, common `DKIM` selectors, and `DMARC` enforcement policies (`none`, `quarantine`, `reject`).
* **SSL/TLS & Web Header Audit (`WBS 1.2`):** Checks certificate expiration, issuer validity, weak TLS protocols, and critical security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`).
* **DNS Hygiene & Stack Detection (`WBS 1.3`):** Checks `CAA` and `DNSSEC` records while passively identifying common SaaS stacks (e.g., Google Workspace, Microsoft 365, Cloudflare) to tailor remediation steps.
* **Plain-English Report Card (`WBS 2.0`):** Translates technical findings into an A–F grade with business-impact summaries and step-by-step fix instructions.

---

## Tech Stack

* **Backend:** Python 3.11+, FastAPI, `dnspython`, `cryptography`, `requests`
* **Frontend / Reporting:** HTML/CSS/JS (or Next.js), WeasyPrint (PDF export)
* **Testing & Quality:** `pytest`, `ruff`

---

## Local Development Setup

### 1. Clone the Repository
```bash
git clone [https://github.com/](https://github.com/)<your-org>/smb-posture-scanner.git
cd smb-posture-scanner
