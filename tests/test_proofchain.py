"""Automated tests for ProofChain hashing, chain verification, auth, API, and QR."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from app import create_app
from app.ledger import GENESIS_HASH, compute_record_hash, verify_chain


@pytest.fixture()
def app(tmp_path: Path):
    db_path = tmp_path / "test_proofchain.db"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE": str(db_path),
            "SECRET_KEY": "test-only-ephemeral-secret",
        }
    )
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


def _get_csrf(client) -> str:
    with client.session_transaction() as sess:
        token = sess.get("csrf_token")
        if not token:
            token = "test-csrf-token"
            sess["csrf_token"] = token
        return token


def _setup_and_login_issuer(client, username="issuer1", password="StrongPassword123!"):
    client.get("/setup")
    token = _get_csrf(client)
    resp = client.post(
        "/setup",
        data={
            "csrf_token": token,
            "username": username,
            "display_name": "Maya Patel",
            "organization": "Chain Forge Academy",
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    return _get_csrf(client)


def _issue_sample(client, csrf_token: str, recipient="Aarav Mehta", course="Applied Cryptography"):
    return client.post(
        "/api/certificates",
        json={
            "recipient_name": recipient,
            "course_title": course,
            "issuing_org": "Chain Forge Academy",
            "issue_date": "2026-12-18",
        },
        headers={"X-CSRF-Token": csrf_token},
    )


def test_canonical_hash_is_deterministic_and_sensitive():
    base = {
        "chain_index": 1,
        "certificate_id": "PC-AAAA-1111",
        "recipient_name": "Aarav Mehta",
        "course_title": "Security Foundations",
        "issuing_org": "Chain Forge Academy",
        "issue_date": "2026-12-18",
        "issued_at": "2026-12-18T10:00:00Z",
        "issuer_username": "issuer1",
        "prev_hash": GENESIS_HASH,
    }
    h1 = compute_record_hash(base)
    h2 = compute_record_hash(dict(base))
    assert h1 == h2
    assert len(h1) == 64

    altered = dict(base, recipient_name="Aarav M.")
    assert compute_record_hash(altered) != h1


def test_verify_chain_empty_and_valid():
    assert verify_chain([])["intact"] is True

    r1 = {
        "chain_index": 1,
        "certificate_id": "PC-0001-AAAA",
        "recipient_name": "Alice",
        "course_title": "Course A",
        "issuing_org": "Org",
        "issue_date": "2026-12-01",
        "issued_at": "2026-12-01T00:00:00Z",
        "issuer_username": "issuer1",
        "prev_hash": GENESIS_HASH,
    }
    r1["record_hash"] = compute_record_hash(r1)

    r2 = {
        "chain_index": 2,
        "certificate_id": "PC-0002-BBBB",
        "recipient_name": "Bob",
        "course_title": "Course B",
        "issuing_org": "Org",
        "issue_date": "2026-12-02",
        "issued_at": "2026-12-02T00:00:00Z",
        "issuer_username": "issuer1",
        "prev_hash": r1["record_hash"],
    }
    r2["record_hash"] = compute_record_hash(r2)

    report = verify_chain([r1, r2])
    assert report["intact"] is True
    assert report["total_records"] == 2
    assert report["valid_records"] == 2


def test_issuer_routes_require_authentication(client):
    assert client.get("/dashboard").status_code == 302
    assert client.get("/api/certificates").status_code == 401
    assert client.post("/api/certificates", json={}).status_code == 401
    assert client.post("/api/certificates/PC-AAAA-1111/revoke", json={}).status_code == 401


def test_setup_is_one_time_only(client):
    _setup_and_login_issuer(client)
    resp = client.get("/setup", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_issue_verify_search_and_qr(client):
    csrf = _setup_and_login_issuer(client)

    # Validation check
    bad = client.post(
        "/api/certificates",
        json={"recipient_name": "A", "course_title": "", "issuing_org": "X", "issue_date": "bad-date"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 400
    assert "fields" in bad.get_json()

    # CSRF check
    no_csrf = client.post(
        "/api/certificates",
        json={
            "recipient_name": "Aarav Mehta",
            "course_title": "Applied Cryptography",
            "issuing_org": "Chain Forge Academy",
            "issue_date": "2026-12-18",
        },
    )
    assert no_csrf.status_code == 403

    # Valid issuance
    resp1 = _issue_sample(client, csrf, "Aarav Mehta", "Applied Cryptography")
    assert resp1.status_code == 201
    cert1 = resp1.get_json()["certificate"]
    assert cert1["chain_index"] == 1
    assert cert1["prev_hash"] == GENESIS_HASH

    resp2 = _issue_sample(client, csrf, "Priya Sharma", "Full-Stack Engineering")
    assert resp2.status_code == 201
    cert2 = resp2.get_json()["certificate"]
    assert cert2["chain_index"] == 2
    assert cert2["prev_hash"] == cert1["record_hash"]

    # Search lookup
    search = client.get("/api/certificates?q=Priya")
    assert search.status_code == 200
    assert search.get_json()["count"] == 1
    assert search.get_json()["certificates"][0]["certificate_id"] == cert2["certificate_id"]

    # Public verification (valid, not_found, invalid)
    v_ok = client.get(f"/api/verify/{cert2['certificate_id']}")
    assert v_ok.status_code == 200
    assert v_ok.get_json()["status"] == "valid"

    v_missing = client.get("/api/verify/PC-9999-ZZZZ")
    assert v_missing.status_code == 404
    assert v_missing.get_json()["status"] == "not_found"

    v_bad = client.get("/api/verify/bad!!")
    assert v_bad.status_code == 400
    assert v_bad.get_json()["status"] == "invalid"

    # QR endpoint returns valid PNG
    qr = client.get(f"/qr/{cert1['certificate_id']}.png")
    assert qr.status_code == 200
    assert qr.mimetype == "image/png"
    assert qr.data.startswith(b"\x89PNG\r\n\x1a\n")

    # Public HTML pages render cleanly
    assert client.get("/").status_code == 200
    assert client.get(f"/verify/{cert1['certificate_id']}").status_code == 200
    assert client.get(f"/certificate/{cert1['certificate_id']}").status_code == 200


def test_revocation_keeps_hash_chain_intact(client):
    csrf = _setup_and_login_issuer(client)
    cert = _issue_sample(client, csrf).get_json()["certificate"]

    rev = client.post(
        f"/api/certificates/{cert['certificate_id']}/revoke",
        json={"reason": "Issued with wrong cohort"},
        headers={"X-CSRF-Token": csrf},
    )
    assert rev.status_code == 200

    # Chain integrity must still be intact because the certificate row was never mutated
    chain = client.get("/api/chain/verify").get_json()
    assert chain["intact"] is True

    # Public verify reports revoked, while original integrity remains valid
    ver = client.get(f"/api/verify/{cert['certificate_id']}").get_json()
    assert ver["status"] == "revoked"
    assert ver["integrity"]["valid"] is True
    assert ver["revocation"]["reason"] == "Issued with wrong cohort"


def test_tamper_detection_after_direct_sqlite_edit(app, client):
    csrf = _setup_and_login_issuer(client)
    c1 = _issue_sample(client, csrf, "Alice", "Course 1").get_json()["certificate"]
    c2 = _issue_sample(client, csrf, "Bob", "Course 2").get_json()["certificate"]
    c3 = _issue_sample(client, csrf, "Charlie", "Course 3").get_json()["certificate"]

    # Simulate unauthorized DB edit directly on record #2
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.execute(
            "UPDATE certificates SET course_title = ? WHERE certificate_id = ?",
            ("Forged PhD Certificate", c2["certificate_id"]),
        )
        conn.commit()

    # Record #1 and #3 still link cleanly, record #2 hash mismatches
    ver2 = client.get(f"/api/verify/{c2['certificate_id']}").get_json()
    assert ver2["status"] == "modified"
    assert "hash_mismatch" in ver2["integrity"]["issues"]

    chain = client.get("/api/chain/verify").get_json()
    assert chain["intact"] is False
    assert chain["broken_records"][0]["certificate_id"] == c2["certificate_id"]
    assert client.get(f"/api/verify/{c1['certificate_id']}").get_json()["status"] == "valid"
    assert client.get(f"/api/verify/{c3['certificate_id']}").get_json()["status"] == "valid"


def test_setup_and_login_csrf_rejection_and_security_headers(client):
    home = client.get("/")
    assert home.status_code == 200
    assert home.headers["X-Content-Type-Options"] == "nosniff"
    assert home.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert home.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in home.headers["Content-Security-Policy"]

    # Missing CSRF on /setup must return 400 cleanly (not 500 UndefinedError)
    bad_setup = client.post("/setup", data={"username": "admin"})
    assert bad_setup.status_code == 400

    # Complete setup, log out, then test missing CSRF on /login
    csrf = _setup_and_login_issuer(client)
    assert client.post("/logout", data={"csrf_token": csrf}).status_code == 302
    bad_login = client.post("/login", data={"username": "issuer1", "password": "wrong"})
    assert bad_login.status_code == 400


def test_deleted_record_breaks_chain_and_downstream_verification(app, client):
    csrf = _setup_and_login_issuer(client)
    c1 = _issue_sample(client, csrf, "Alice", "Course 1").get_json()["certificate"]
    c2 = _issue_sample(client, csrf, "Bob", "Course 2").get_json()["certificate"]
    c3 = _issue_sample(client, csrf, "Charlie", "Course 3").get_json()["certificate"]

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.execute("DELETE FROM certificates WHERE certificate_id = ?", (c2["certificate_id"],))
        conn.commit()

    chain = client.get("/api/chain/verify").get_json()
    assert chain["intact"] is False
    issues = chain["broken_records"][0]["issues"]
    assert "prev_hash_mismatch" in issues
    assert "sequence_gap" in issues

    v3 = client.get(f"/api/verify/{c3['certificate_id']}").get_json()
    assert v3["status"] == "modified"
    assert client.get(f"/api/verify/{c1['certificate_id']}").get_json()["status"] == "valid"


def test_healthz_and_production_env_configuration(monkeypatch, tmp_path: Path, client):
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.get_json() == {"status": "ok"}

    custom_db = tmp_path / "persistent" / "prod_proofchain.db"
    monkeypatch.setenv("PROOFCHAIN_DATABASE_PATH", str(custom_db))
    monkeypatch.setenv("PROOFCHAIN_SECRET_KEY", "prod-test-secret-value")
    monkeypatch.setenv("PROOFCHAIN_SESSION_COOKIE_SECURE", "1")
    monkeypatch.setenv("PROOFCHAIN_TRUST_PROXY", "1")

    prod_app = create_app({"TESTING": True})
    assert prod_app.config["DATABASE"] == str(custom_db)
    assert prod_app.config["SECRET_KEY"] == "prod-test-secret-value"
    assert prod_app.config["SESSION_COOKIE_SECURE"] is True
    assert custom_db.exists()


def test_d1_connection_adapter_end_to_end(tmp_path: Path):
    """Verify D1Connection bridges Flask queries to a D1-style prepare/bind/all/run API."""
    from types import SimpleNamespace

    from app.d1 import D1Connection

    backing = sqlite3.connect(":memory:")
    backing.row_factory = sqlite3.Row
    migrations_sql = (
        Path(__file__).resolve().parent.parent / "migrations" / "0001_initial.sql"
    ).read_text(encoding="utf-8")
    backing.executescript(migrations_sql)

    class FakeD1Statement:
        def __init__(self, sql: str, params=()):
            self.sql = sql
            self.params = params

        def bind(self, *params):
            return FakeD1Statement(self.sql, params)

        async def all(self):
            rows = [dict(r) for r in backing.execute(self.sql, self.params).fetchall()]
            return SimpleNamespace(results=rows)

        async def run(self):
            backing.execute(self.sql, self.params)
            backing.commit()
            return SimpleNamespace(success=True)

    class FakeD1Binding:
        def prepare(self, sql: str):
            return FakeD1Statement(sql)

    async def fake_run_sync(coro):
        return await coro

    import asyncio

    def sync_runner(coro):
        return asyncio.run(fake_run_sync(coro))

    fake_binding = FakeD1Binding()
    d1_app = create_app(
        {
            "TESTING": True,
            "USE_D1": True,
            "DATABASE": str(tmp_path / "unused.db"),
            "SECRET_KEY": "d1-test-secret",
            "SESSION_COOKIE_SECURE": False,
        }
    )

    @d1_app.before_request
    def inject_fake_d1():
        from flask import request

        request.environ["workers.env"] = SimpleNamespace(
            DB=fake_binding,
            PROOFCHAIN_SECRET_KEY="d1-test-secret",
        )

    # Patch D1Connection's default run_sync during this test
    from app import db as db_mod

    orig_d1 = db_mod.D1Connection
    db_mod.D1Connection = lambda binding: orig_d1(binding, run_sync_fn=sync_runner)
    try:
        d1_client = d1_app.test_client()
        assert d1_client.get("/healthz").status_code == 200
        csrf = _setup_and_login_issuer(d1_client, username="d1issuer")
        issued = _issue_sample(d1_client, csrf, "D1 Recipient", "D1 Course")
        assert issued.status_code == 201
        cert = issued.get_json()["certificate"]
        ver = d1_client.get(f"/api/verify/{cert['certificate_id']}")
        assert ver.status_code == 200
        assert ver.get_json()["status"] == "valid"

        rev = d1_client.post(
            f"/api/certificates/{cert['certificate_id']}/revoke",
            json={"reason": "D1 test revoke"},
            headers={"X-CSRF-Token": csrf},
        )
        assert rev.status_code == 200
        assert d1_client.get("/api/chain/verify").get_json()["intact"] is True
    finally:
        db_mod.D1Connection = orig_d1
        backing.close()


def test_pure_python_pbkdf2_fallback(monkeypatch):
    """Ensure password hashing works in Pyodide/Workers where hashlib.pbkdf2_hmac is absent."""
    import hashlib

    from app.auth import hash_password, verify_password

    monkeypatch.delattr(hashlib, "pbkdf2_hmac", raising=False)
    hashed = hash_password("WorkerSafePass123!")
    assert hashed.startswith("pbkdf2:sha256:20000$")
    assert verify_password(hashed, "WorkerSafePass123!") is True
    assert verify_password(hashed, "WrongPassword") is False




