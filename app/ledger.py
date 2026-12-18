"""Canonical hashing and hash-linked ledger verification for ProofChain.

Important honesty note:
ProofChain uses a locally maintained, append-only hash-linked ledger stored in
SQLite. It is NOT a decentralized or public blockchain. It detects accidental
corruption and naive database edits by linking each record's SHA-256 hash to
the previous record's hash.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

GENESIS_HASH = "0" * 64


def generate_certificate_id() -> str:
    """Generate a readable, unique certificate ID (e.g., PC-A1B2-C3D4)."""
    token = secrets.token_hex(4).upper()
    return f"PC-{token[:4]}-{token[4:]}"


def canonical_payload(record: dict[str, Any]) -> dict[str, Any]:
    """Return the exact canonical subset of fields covered by SHA-256."""
    return {
        "chain_index": int(record["chain_index"]),
        "certificate_id": str(record["certificate_id"]),
        "recipient_name": str(record["recipient_name"]),
        "course_title": str(record["course_title"]),
        "issuing_org": str(record["issuing_org"]),
        "issue_date": str(record["issue_date"]),
        "issued_at": str(record["issued_at"]),
        "issuer_username": str(record["issuer_username"]),
        "prev_hash": str(record["prev_hash"]),
    }


def compute_record_hash(record: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest of a certificate's canonical data."""
    payload = canonical_payload(record)
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_single_record(
    record: dict[str, Any],
    expected_prev_hash: str | None = None,
    expected_chain_index: int | None = None,
) -> dict[str, Any]:
    """Verify a single certificate record's hash and optional chain linkage."""
    recomputed = compute_record_hash(record)
    stored_hash = str(record["record_hash"])
    stored_prev = str(record["prev_hash"])
    issues: list[str] = []

    if recomputed != stored_hash:
        issues.append("hash_mismatch")

    if expected_prev_hash is not None and stored_prev != expected_prev_hash:
        issues.append("prev_hash_mismatch")

    if expected_chain_index is not None and int(record["chain_index"]) != expected_chain_index:
        issues.append("sequence_gap")

    return {
        "certificate_id": record["certificate_id"],
        "chain_index": int(record["chain_index"]),
        "valid": len(issues) == 0,
        "issues": issues,
        "stored_hash": stored_hash,
        "recomputed_hash": recomputed,
        "stored_prev_hash": stored_prev,
        "expected_prev_hash": expected_prev_hash,
    }


def verify_chain(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Walk the entire hash-linked ledger in ascending chain_index order.

    Returns a structured report showing whether the chain is intact, how many
    records were checked, and the exact anomalies if tampering is detected.
    """
    if not records:
        return {
            "intact": True,
            "total_records": 0,
            "valid_records": 0,
            "broken_records": [],
            "head_hash": GENESIS_HASH,
            "message": "Ledger is empty. No records to verify.",
        }

    expected_prev = GENESIS_HASH
    expected_index = 1
    broken: list[dict[str, Any]] = []
    valid_count = 0

    for record in records:
        result = verify_single_record(
            record,
            expected_prev_hash=expected_prev,
            expected_chain_index=expected_index,
        )
        if result["valid"]:
            valid_count += 1
        else:
            broken.append(result)

        # Advance expected_prev to the stored hash so downstream records are
        # checked against what is actually linked to them in the table.
        expected_prev = str(record["record_hash"])
        expected_index = int(record["chain_index"]) + 1

    intact = len(broken) == 0
    return {
        "intact": intact,
        "total_records": len(records),
        "valid_records": valid_count,
        "broken_records": broken,
        "head_hash": str(records[-1]["record_hash"]),
        "message": (
            f"All {len(records)} record(s) passed SHA-256 hash and chain-link checks."
            if intact
            else f"Tampering or corruption detected in {len(broken)} record(s)."
        ),
    }
