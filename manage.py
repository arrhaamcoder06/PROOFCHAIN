"""Command-line management utilities for ProofChain.

Usage:
    python manage.py init-db
    python manage.py create-issuer --username admin --name "Admin" --org "Chain Forge"
    python manage.py verify-chain
    python manage.py seed-demo --issuer admin
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from datetime import date, datetime, timezone

from app import create_app
from app.auth import hash_password
from app.db import fetch_all_certificates, get_db, init_db
from app.ledger import verify_chain
from app.routes import USERNAME_RE, _issue_certificate_record


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def cmd_init_db(_args) -> int:
    app = create_app()
    init_db(app)
    print(f"Database initialized at {app.config['DATABASE']}")
    return 0


def cmd_create_issuer(args) -> int:
    if not USERNAME_RE.match(args.username):
        print("Error: Username must be 3–40 chars (letters, numbers, ., _, -).", file=sys.stderr)
        return 1

    password = args.password or getpass.getpass("Password (min 8 chars): ")
    if len(password) < 8:
        print("Error: Password must be at least 8 characters.", file=sys.stderr)
        return 1

    app = create_app()
    with app.app_context():
        conn = get_db()
        existing = conn.execute(
            "SELECT 1 FROM issuers WHERE username = ?", (args.username,)
        ).fetchone()
        if existing:
            print(f"Error: Issuer '{args.username}' already exists.", file=sys.stderr)
            return 1

        conn.execute(
            """
            INSERT INTO issuers (username, display_name, organization, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (args.username, args.name, args.org, hash_password(password), _utc_now_iso()),
        )
        conn.commit()
    print(f"Created issuer '{args.username}' ({args.org}).")
    return 0


def cmd_verify_chain(_args) -> int:
    app = create_app()
    with app.app_context():
        conn = get_db()
        records = fetch_all_certificates(conn)
        report = verify_chain(records)
    print(json.dumps(report, indent=2))
    return 0 if report["intact"] else 2


def cmd_seed_demo(args) -> int:
    app = create_app()
    samples = [
        ("Aarav Mehta", "Applied Cryptography & Security", "Chain Forge Academy", "2026-12-10"),
        ("Priya Sharma", "Full-Stack Web Engineering", "Chain Forge Academy", "2026-12-14"),
        ("Daniel Okafor", "Hackathon Finalist — Track: Trust Tech", "Chain Forge Hackathon", date.today().isoformat()),
    ]
    with app.app_context():
        conn = get_db()
        issuer = conn.execute(
            "SELECT username FROM issuers WHERE username = ?", (args.issuer,)
        ).fetchone()
        if issuer is None:
            print(f"Error: Issuer '{args.issuer}' not found. Run create-issuer first.", file=sys.stderr)
            return 1
        for recipient, course, org, issue_date in samples:
            rec = _issue_certificate_record(
                conn,
                recipient_name=recipient,
                course_title=course,
                issuing_org=org,
                issue_date=issue_date,
                issuer_username=issuer["username"],
            )
            print(f"Issued {rec['certificate_id']} -> {recipient} ({course})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ProofChain management CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-db", help="Initialize the SQLite database schema")
    p_init.set_defaults(func=cmd_init_db)

    p_issuer = sub.add_parser("create-issuer", help="Create an authorized issuer account")
    p_issuer.add_argument("--username", required=True)
    p_issuer.add_argument("--name", required=True)
    p_issuer.add_argument("--org", required=True)
    p_issuer.add_argument("--password", default=None, help="Omit to enter securely via prompt")
    p_issuer.set_defaults(func=cmd_create_issuer)

    p_verify = sub.add_parser("verify-chain", help="Audit the entire hash-linked ledger")
    p_verify.set_defaults(func=cmd_verify_chain)

    p_seed = sub.add_parser("seed-demo", help="Issue sample certificates for demo")
    p_seed.add_argument("--issuer", required=True)
    p_seed.set_defaults(func=cmd_seed_demo)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
