# ProofChain — Demo Walkthrough (2–3 Minutes)

## 1. Opening (20s)
> "Digital certificates are easy to edit and slow to verify. **ProofChain** makes digital certificates easier to verify and harder to fake—using Python, Flask, SQLite, SHA-256 hash chaining, and QR codes."

## 2. Honest Architecture Note (15s)
> "ProofChain uses a **locally maintained, hash-linked SQLite ledger**, not a decentralized or public blockchain. Every certificate is canonically hashed with SHA-256 and linked to the previous record's hash so accidental corruption and direct database edits are caught immediately."

## 3. Live Walkthrough (90s)
1. **Home (`/`)** — Show the quick certificate verification box, live ledger status (`Intact`), and honest security scope section.
2. **Issuer Setup / Sign In (`/setup` → `/login`)** — Show that no default passwords or secrets are hardcoded in source code; `/setup` locks itself once the first issuer exists.
3. **Issue a Certificate (`/dashboard`)** — Enter a recipient name, achievement/course, organization, and issue date. Click **Issue Certificate** and highlight:
   - Unique certificate ID (`PC-XXXX-XXXX`)
   - Sequential ledger position (`#1`, `#2`, ...)
   - SHA-256 digest and `prev_hash` linkage
4. **Printable Certificate (`/certificate/<id>`)** — Click **View** to show the formal landscape A4 **Certificate of Achievement** (navy/ivory/gold double-line border, corner ornaments, dynamic details, QR code, and `Print / Save PDF`).
5. **Public Verification (`/verify/<id>`)** — Click **Verify** (or scan the QR code). Show the **Valid** badge, recorded details, and matching stored vs. recomputed SHA-256 digests.
6. **Chain Audit & Tamper Detection** — Click **Audit Hash Chain** on `/dashboard`. Explain how direct edits trigger `hash_mismatch` (`Modified`) and deleted records trigger `prev_hash_mismatch` / `sequence_gap` / `missing_predecessor` (verified by `pytest`).
7. **Non-Destructive Revocation** — Click **Revoke**, enter a reason, and re-run **Audit Hash Chain**: the chain stays **intact** while `/verify/<id>` clearly reports **Revoked** and the certificate displays a `REVOKED` watermark.

## 4. Closing (15s)
> "ProofChain runs locally with zero paid APIs or cloud lock-in, includes 9 passing automated tests, and produces print-ready verifiable certificates. Natural next steps would be Ed25519 issuer signatures and external head-hash anchoring."
