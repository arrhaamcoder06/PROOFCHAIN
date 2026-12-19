<p align="center">
  <img src="app/static/img/proofchain-logo.png" alt="ProofChain — Issue • Verify • Trust" width="220">
</p>

<h1 align="center">ProofChain</h1>

<p align="center"><strong>Making digital certificates easier to verify and harder to fake.</strong></p>

> **Project description (GitHub):** A lightweight Python/Flask digital certificate issuing and verification platform featuring canonical SHA-256 hashing, a local hash-linked SQLite ledger, QR-code verification, tamper detection, and a printable landscape A4 Certificate of Achievement.

**Repository:** https://github.com/arrhaamcoder06/PROOFCHAIN  
**Live Deployment (Cloudflare Workers + D1):** https://proofchain.arrhaamjain.workers.dev

**Keywords / Topics:** `python`, `flask`, `sqlite`, `sha256`, `hash-chain`, `digital-certificates`, `certificate-verification`, `qr-code`, `tamper-detection`, `hackathon`, `security`

---

## Overview & Purpose

Traditional digital certificates are easy to alter and slow to verify. **ProofChain** solves this with a straightforward, zero-cost, self-hosted workflow:

1. An authorized issuer logs in and issues a digital certificate with recipient, achievement, organization, and date details.
2. ProofChain assigns a unique certificate ID, computes a deterministic SHA-256 digest of the canonical record data, and links it to the previous record's hash inside an append-only local SQLite ledger.
3. Anyone can verify a certificate's authenticity—without logging in—using its unique ID or QR code, and view/print a formal landscape A4 **Certificate of Achievement**.

Built as a fresh project for the **Chain Forge Hackathon**.

---

## Features

- **Protected Issuer Dashboard**
  - One-time `/setup` flow for creating the first issuer account (no hardcoded passwords or default credentials in source code).
  - Session-based authentication with Werkzeug password hashing and CSRF protection on state-changing requests.
  - Issue new certificates, search/lookup issued records by ID, recipient, course, or organization, and run a full ledger integrity audit.
- **Certificate Integrity & Tamper Detection**
  - Deterministic canonical JSON serialization + **SHA-256** digest for every certificate.
  - Hash-linked sequential records (`prev_hash` chaining from record `#1`'s 64-zero genesis hash).
  - Detects direct edits (`hash_mismatch`), broken links (`prev_hash_mismatch`), sequence gaps (`sequence_gap`), and deleted predecessors (`missing_predecessor`).
  - Separate `revocations` table so revoking a certificate never mutates its original hash-linked record.
- **Public Verification & Printable Certificates**
  - Public `/verify` and `/verify/<id>` pages distinguish **Valid**, **Revoked**, **Modified (Tampered)**, **Not Found**, and **Invalid**.
  - Dynamic in-memory PNG QR code generation (`/qr/<id>.png`) linking directly to the certificate's public verification page.
  - Formal, responsive **landscape A4 Certificate of Achievement** (`/certificate/<id>`) with navy/ivory/gold double-line border, corner ornaments, dynamic issuer/recipient metadata, QR code, and dedicated `@media print` CSS.
- **CLI Utilities & Automated Tests**
  - `manage.py` helper for DB initialization, issuer creation, demo seeding, and CLI chain verification.
  - `pytest` test suite covering hashing, chain verification, auth, CSRF, security headers, QR generation, revocation, and tamper detection.

---

## Technology Stack

- **Backend:** Python 3, Flask 3
- **Database:** SQLite (standard library `sqlite3`)
- **Security & Integrity:** `hashlib` (SHA-256), Werkzeug password hashing, session cookies (`HttpOnly`, `SameSite=Lax`), CSRF tokens, security headers (including CSP)
- **QR Codes:** `qrcode[pil]` + `Pillow` (generated in memory; no temporary image files written to disk)
- **Frontend:** Jinja2 HTML templates, custom CSS, vanilla JavaScript (no frontend frameworks, no paid APIs, no cloud dependencies)
- **Testing:** `pytest`

---

## Architecture Overview

```text
PROOFCHAIN/
├── app/
│   ├── __init__.py          # Flask app factory, secret key loading, security headers
│   ├── db.py                # SQLite schema (issuers, certificates, revocations) & helpers
│   ├── ledger.py            # Canonical JSON serialization, SHA-256 hashing & chain audit
│   ├── auth.py              # Password hashing & login_required / api_login_required guards
│   ├── qr.py                # In-memory PNG QR code generator
│   ├── routes.py            # Public pages, setup/auth, protected dashboard & JSON APIs
│   ├── static/
│   │   ├── css/style.css    # Dark graphite/navy app theme + landscape A4 print certificate CSS
│   │   └── js/              # Vanilla JS (app.js, dashboard.js, verify.js)
│   └── templates/           # Jinja2 templates (index, verify, certificate, dashboard, login, setup, error, base)
├── tests/
│   └── test_proofchain.py   # Automated pytest suite (9 tests)
├── manage.py                # CLI helper (init-db, create-issuer, seed-demo, verify-chain)
├── run.py                   # Flask server entry point
├── requirements.txt         # Python dependencies
├── LICENSE                  # MIT License
├── DEMO_SCRIPT.md           # Concise hackathon demonstration walkthrough
└── README.md
```

Runtime files (`instance/proofchain.db`, `instance/.secret_key`, `.venv/`, caches) are created locally when you run the app and are excluded from Git via `.gitignore`.

---

## How Certificate Hashing & the Hash-Linked Ledger Work

1. **Canonical Serialization:** When a certificate is issued inside a SQLite `BEGIN IMMEDIATE` transaction, ProofChain builds a dictionary containing `chain_index`, `certificate_id`, `recipient_name`, `course_title`, `issuing_org`, `issue_date`, `issued_at` (UTC ISO-8601), `issuer_username`, and `prev_hash`. It serializes this dictionary using `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
2. **SHA-256 Digest:** The UTF-8 bytes are hashed with SHA-256 to produce `record_hash`. Even a one-character change in any field produces a completely different digest.
3. **Hash Chaining:** Record `#1` sets `prev_hash` to `"0" * 64` (genesis hash). Every subsequent record sets `prev_hash` to the previous record's `record_hash`.
4. **Verification & Audit:**
   - Single-certificate verification (`/verify/<id>`, `/api/verify/<id>`) recomputes the record's SHA-256 hash, checks its link to the preceding record (`chain_index - 1`), and checks the `revocations` table.
   - Full-ledger audit (`/api/chain/verify`, `manage.py verify-chain`, or the dashboard **Audit Hash Chain** button) walks every record in ascending `chain_index` order and flags any hash mismatch, broken link, or sequence gap.
5. **Non-Destructive Revocation:** Revoking a certificate inserts a record into `revocations` without modifying the original row in `certificates`, keeping the hash chain intact while reporting the certificate as **Revoked**.

---

## Installation & Launch (Windows PowerShell)

### Prerequisites
- Python 3.10+ (tested on Python 3.15.3)

### Setup & Run
```powershell
cd PROOFCHAIN
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## Creating an Issuer Account

No default passwords or secret keys are stored in the repository. A random Flask secret key is automatically generated in `instance/.secret_key` on first launch (or read from the `PROOFCHAIN_SECRET_KEY` environment variable if set).

- **Option 1 — Web UI (recommended for first run):** Visit **`http://127.0.0.1:5000/setup`**. This route is only active while zero issuer accounts exist; once an issuer is created, it redirects to `/login`.
- **Option 2 — CLI:**
  ```powershell
  .\.venv\Scripts\python.exe manage.py create-issuer --username admin --name "Your Name" --org "Your Organization"
  ```
- **Optional sample certificates (for local testing):**
  ```powershell
  .\.venv\Scripts\python.exe manage.py seed-demo --issuer admin
  ```

---

## Issuing, Verifying, and Revoking Certificates

- **Issue:** Sign in at `/login`, open `/dashboard`, enter recipient name, course/achievement, issuing organization, and issue date, then click **Issue Certificate**. ProofChain generates a unique ID (`PC-XXXX-XXXX`), links the record into the ledger, and shows quick links to view or verify it.
- **View & Print:** Click **View** on any certificate (or open `/certificate/<id>`) to see the printable landscape A4 **Certificate of Achievement** with its QR code and click **Print / Save PDF**.
- **Verify:** Visit `/verify`, enter a certificate ID (or scan its QR code / open `/verify/<id>`). The page displays the status badge (**Valid**, **Revoked**, **Modified**, **Not Found**, or **Invalid**), recorded details, and stored vs. recomputed SHA-256 hashes.
- **Revoke:** On `/dashboard`, click **Revoke** next to a valid certificate, enter a reason, and confirm. Its verification page will report **Revoked** while keeping the original hash-linked record intact.
- **Audit from CLI:**
  ```powershell
  .\.venv\Scripts\python.exe manage.py verify-chain
  ```

---

## Running Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

The suite covers canonical hashing determinism, chain verification, authentication guards, one-time setup lockout, CSRF rejection, security headers, certificate issuance/search, QR code PNG output, non-destructive revocation, direct SQLite tamper detection, and deleted-record detection.

---

## Honest Security Limitations

- **Local hash-linked ledger (not a decentralized blockchain):** ProofChain stores its ledger in a single local SQLite database. It does **not** use a public blockchain, peer-to-peer network, or multi-node consensus.
- **Full-DB write threat model:** ProofChain reliably detects accidental corruption and naive edits or deletions in SQLite. However, someone with full write access to the database file could theoretically alter a record *and* recompute every subsequent `record_hash` and `prev_hash` from that record onward. Production systems needing stronger guarantees should pair hash chaining with asymmetric digital signatures (e.g., Ed25519) and periodic external anchoring of the head hash.
- **Local development server & cookies:** `run.py` uses Flask's built-in development server over HTTP (`127.0.0.1:5000`), and `SESSION_COOKIE_SECURE` is not enabled by default so local sessions work without TLS. Use a production WSGI server behind HTTPS and enable secure cookies before any public deployment.

---

## Deploying to Cloudflare Workers + D1 (Free Tier)

ProofChain runs on **Cloudflare Python Workers** using `workers.wsgi` and **Cloudflare D1** (`app/d1.py` + `migrations/0001_initial.sql`), configured via [`wrangler.jsonc`](wrangler.jsonc), [`pyproject.toml`](pyproject.toml), and [`app/worker.py`](app/worker.py).

```powershell
# 1. Apply D1 schema migration
npx wrangler d1 migrations apply proofchain-db --remote

# 2. Set a production session secret
npx wrangler secret put PROOFCHAIN_SECRET_KEY

# 3. Deploy the Python Worker
uvx --from workers-py pywrangler deploy
```

For local Workers emulation:
```powershell
npx wrangler d1 migrations apply proofchain-db --local
uvx --from workers-py pywrangler dev --port 8787
```

---

## Deploying to Render

This repository includes a [`render.yaml`](render.yaml) Blueprint configured for Gunicorn and persistent SQLite storage:

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `gunicorn run:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 60`
- **Health check path:** `/healthz`
- **Persistent disk:** Mount at `/var/data` (1 GB) with `PROOFCHAIN_DATABASE_PATH=/var/data/proofchain.db`
- **Environment variables:**
  - `PROOFCHAIN_SECRET_KEY` (auto-generated secret value on Render)
  - `PROOFCHAIN_DATABASE_PATH=/var/data/proofchain.db`
  - `PROOFCHAIN_SESSION_COOKIE_SECURE=1`
  - `PROOFCHAIN_TRUST_PROXY=1`
  - `PYTHON_VERSION=3.12.7`

> **Important:** Render persistent disks require a **paid** instance plan (such as **Starter**). Without a persistent disk, SQLite data stored on Render's ephemeral filesystem will be wiped on restarts or redeploys. Single-worker Gunicorn (`--workers 1 --threads 4`) is used intentionally to avoid multi-process SQLite write contention.

---

## API Overview

| Endpoint | Auth | Description |
|---|---|---|
| `GET /healthz` | Public | Lightweight health check (`{"status": "ok"}`, no private data) |
| `GET /api/verify/<id>` | Public | Verify a certificate ID and return status, details, and hash evidence |
| `GET /api/chain/verify` | Public | Run a full-ledger SHA-256 and chain-link integrity audit |
| `GET /qr/<id>.png` | Public | Return a PNG QR code linking to `/verify/<id>` |
| `GET /api/certificates` | Issuer | List or search issued certificates (`?q=...`) |
| `POST /api/certificates` | Issuer + CSRF | Issue a new hash-linked certificate |
| `POST /api/certificates/<id>/revoke` | Issuer + CSRF | Record a revocation without mutating the certificate row |

---

## License

Released under the [MIT License](LICENSE). Copyright © 2026 arrhaamcoder_06.
