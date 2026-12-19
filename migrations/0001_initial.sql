-- ProofChain D1 initial schema
CREATE TABLE IF NOT EXISTS issuers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    organization TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_index INTEGER NOT NULL UNIQUE,
    certificate_id TEXT NOT NULL UNIQUE,
    recipient_name TEXT NOT NULL,
    course_title TEXT NOT NULL,
    issuing_org TEXT NOT NULL,
    issue_date TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    issuer_username TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id TEXT NOT NULL UNIQUE,
    revoked_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    FOREIGN KEY (certificate_id) REFERENCES certificates (certificate_id)
);

CREATE INDEX IF NOT EXISTS idx_certificates_chain_index
    ON certificates (chain_index);
CREATE INDEX IF NOT EXISTS idx_certificates_certificate_id
    ON certificates (certificate_id);
