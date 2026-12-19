"""Flask routes and JSON API endpoints for ProofChain."""

from __future__ import annotations

import re
import secrets
import sqlite3
from datetime import date, datetime, timezone
from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from .auth import api_login_required, hash_password, is_authenticated, login_required, verify_password
from .db import (
    count_issuers,
    fetch_all_certificates,
    fetch_certificate_by_id,
    fetch_previous_record,
    fetch_revocation,
    fetch_revocation_map,
    get_db,
)
from .ledger import (
    GENESIS_HASH,
    compute_record_hash,
    generate_certificate_id,
    verify_chain,
    verify_single_record,
)
from .qr import generate_qr_png

bp = Blueprint("main", __name__)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,40}$")
CERT_ID_RE = re.compile(r"^[A-Za-z0-9-]{4,40}$")


def _get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _validate_csrf() -> bool:
    expected = session.get("csrf_token")
    if not expected:
        return False
    provided = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or ""
    )
    return secrets.compare_digest(expected, provided)


def _safe_next_url(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("main.dashboard")


def _validate_iso_date(value: str) -> str | None:
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return None
    if parsed.year < 1990 or parsed.year > 2100:
        return None
    return parsed.isoformat()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _build_verification_result(conn: sqlite3.Connection, cert_id: str) -> dict[str, Any]:
    """Compute the authoritative public verification status for a certificate ID."""
    cleaned = cert_id.strip().upper()
    if not cleaned or not CERT_ID_RE.match(cleaned):
        return {
            "found": False,
            "status": "invalid",
            "certificate_id": cleaned,
            "message": "Invalid certificate ID format.",
            "certificate": None,
            "integrity": None,
            "revocation": None,
        }

    record = fetch_certificate_by_id(conn, cleaned)
    if record is None:
        return {
            "found": False,
            "status": "not_found",
            "certificate_id": cleaned,
            "message": "No certificate with this ID exists in the ProofChain ledger.",
            "certificate": None,
            "integrity": None,
            "revocation": None,
        }

    chain_index = int(record["chain_index"])
    missing_predecessor = False
    if chain_index == 1:
        expected_prev = GENESIS_HASH
    else:
        prev_record = fetch_previous_record(conn, chain_index)
        if prev_record is None:
            expected_prev = None
            missing_predecessor = True
        else:
            expected_prev = str(prev_record["record_hash"])

    integrity = verify_single_record(record, expected_prev_hash=expected_prev)
    if missing_predecessor:
        integrity["valid"] = False
        integrity["issues"].append("missing_predecessor")
    revocation = fetch_revocation(conn, record["certificate_id"])

    if not integrity["valid"]:
        status = "modified"
        if missing_predecessor:
            message = "Chain link broken: the preceding record in the ledger is missing."
        elif "hash_mismatch" in integrity["issues"]:
            message = "Tampering detected: stored record data does not match its SHA-256 hash."
        else:
            message = "Tampering detected: previous hash link does not match the prior record."
    elif revocation is not None:
        status = "revoked"
        message = "This certificate's original record is intact, but it has been revoked by the issuer."
    else:
        status = "valid"
        message = "Authentic record: SHA-256 hash and previous-record chain link are intact."

    verify_url = url_for("main.verify_page", cert_id=record["certificate_id"], _external=True)
    qr_url = url_for("main.certificate_qr", cert_id=record["certificate_id"])
    cert_url = url_for("main.certificate_view", cert_id=record["certificate_id"])

    return {
        "found": True,
        "status": status,
        "certificate_id": record["certificate_id"],
        "message": message,
        "certificate": {
            "certificate_id": record["certificate_id"],
            "chain_index": chain_index,
            "recipient_name": record["recipient_name"],
            "course_title": record["course_title"],
            "issuing_org": record["issuing_org"],
            "issue_date": record["issue_date"],
            "issued_at": record["issued_at"],
            "issuer_username": record["issuer_username"],
            "prev_hash": record["prev_hash"],
            "record_hash": record["record_hash"],
        },
        "integrity": integrity,
        "revocation": revocation,
        "links": {
            "verify_url": verify_url,
            "qr_url": qr_url,
            "certificate_url": cert_url,
        },
    }


def _issue_certificate_record(
    conn: Any,
    *,
    recipient_name: str,
    course_title: str,
    issuing_org: str,
    issue_date: str,
    issuer_username: str,
) -> dict[str, Any]:
    """Append a new hash-linked certificate inside an immediate SQLite transaction."""
    for attempt in range(3):
        conn.execute("BEGIN IMMEDIATE")
        try:
            latest = conn.execute(
                "SELECT chain_index, record_hash FROM certificates ORDER BY chain_index DESC LIMIT 1"
            ).fetchone()
            if latest is None:
                chain_index = 1
                prev_hash = GENESIS_HASH
            else:
                chain_index = int(latest["chain_index"]) + 1
                prev_hash = str(latest["record_hash"])

            cert_id = generate_certificate_id()
            while conn.execute(
                "SELECT 1 FROM certificates WHERE certificate_id = ?", (cert_id,)
            ).fetchone():
                cert_id = generate_certificate_id()

            record = {
                "chain_index": chain_index,
                "certificate_id": cert_id,
                "recipient_name": recipient_name,
                "course_title": course_title,
                "issuing_org": issuing_org,
                "issue_date": issue_date,
                "issued_at": _utc_now_iso(),
                "issuer_username": issuer_username,
                "prev_hash": prev_hash,
            }
            record["record_hash"] = compute_record_hash(record)

            conn.execute(
                """
                INSERT INTO certificates (
                    chain_index, certificate_id, recipient_name, course_title,
                    issuing_org, issue_date, issued_at, issuer_username,
                    prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["chain_index"],
                    record["certificate_id"],
                    record["recipient_name"],
                    record["course_title"],
                    record["issuing_org"],
                    record["issue_date"],
                    record["issued_at"],
                    record["issuer_username"],
                    record["prev_hash"],
                    record["record_hash"],
                ),
            )
            conn.commit()
            return record
        except Exception as exc:
            conn.rollback()
            if "chain_index" in str(exc) and attempt < 2:
                continue
            raise
    raise RuntimeError("Failed to issue certificate after retries.")


@bp.app_context_processor
def inject_globals() -> dict[str, Any]:
    conn = get_db()
    return {
        "csrf_token": _get_csrf_token(),
        "is_authenticated": is_authenticated(),
        "current_issuer": {
            "username": session.get("issuer_username"),
            "display_name": session.get("issuer_display_name"),
            "organization": session.get("issuer_organization"),
        }
        if is_authenticated()
        else None,
        "needs_setup": count_issuers(conn) == 0,
    }


# ---------------------------------------------------------------------------
# Public pages
# ---------------------------------------------------------------------------


@bp.route("/healthz", methods=["GET"])
def healthz():
    """Lightweight health check for Render and uptime monitors (no private data)."""
    return jsonify({"status": "ok"}), 200


@bp.route("/")
def index():
    conn = get_db()
    records = fetch_all_certificates(conn)
    chain_report = verify_chain(records)
    return render_template(
        "index.html",
        total_certificates=len(records),
        chain_intact=chain_report["intact"],
        head_hash=chain_report["head_hash"],
    )


@bp.route("/verify")
@bp.route("/verify/<cert_id>")
def verify_page(cert_id: str | None = None):
    query_id = cert_id or request.args.get("id", "").strip()
    result = None
    if query_id:
        conn = get_db()
        result = _build_verification_result(conn, query_id)
    return render_template("verify.html", query_id=query_id, result=result)


@bp.route("/certificate/<cert_id>")
def certificate_view(cert_id: str):
    conn = get_db()
    result = _build_verification_result(conn, cert_id)
    if not result["found"]:
        abort(404)
    return render_template("certificate.html", result=result)


@bp.route("/qr/<cert_id>.png")
def certificate_qr(cert_id: str):
    conn = get_db()
    record = fetch_certificate_by_id(conn, cert_id)
    if record is None:
        abort(404)
    verify_url = url_for("main.verify_page", cert_id=record["certificate_id"], _external=True)
    png_bytes = generate_qr_png(verify_url)
    return Response(
        png_bytes,
        mimetype="image/png",
        headers={"Cache-Control": "public, max-age=300"},
    )


# ---------------------------------------------------------------------------
# Authentication & first-time setup
# ---------------------------------------------------------------------------


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    conn = get_db()
    if count_issuers(conn) > 0:
        flash("Issuer account is already configured. Please sign in.", "info")
        return redirect(url_for("main.login"))

    if request.method == "POST":
        if not _validate_csrf():
            flash("Invalid form token. Please try again.", "error")
            return render_template("setup.html", form={}), 400

        username = request.form.get("username", "").strip()
        display_name = request.form.get("display_name", "").strip()
        organization = request.form.get("organization", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        errors: list[str] = []
        if not USERNAME_RE.match(username):
            errors.append("Username must be 3–40 characters (letters, numbers, ., _, -).")
        if len(display_name) < 2 or len(display_name) > 80:
            errors.append("Display name must be between 2 and 80 characters.")
        if len(organization) < 2 or len(organization) > 120:
            errors.append("Organization name must be between 2 and 120 characters.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters long.")
        if password != confirm:
            errors.append("Passwords do not match.")

        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("setup.html", form=request.form), 400

        conn.execute("BEGIN IMMEDIATE")
        try:
            if count_issuers(conn) > 0:
                conn.rollback()
                flash("Issuer account is already configured. Please sign in.", "info")
                return redirect(url_for("main.login"))

            conn.execute(
                """
                INSERT INTO issuers (username, display_name, organization, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, display_name, organization, hash_password(password), _utc_now_iso()),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

        session.clear()
        session["issuer_username"] = username
        session["issuer_display_name"] = display_name
        session["issuer_organization"] = organization
        session["csrf_token"] = secrets.token_urlsafe(32)
        flash("Issuer account created. Welcome to ProofChain!", "success")
        return redirect(url_for("main.dashboard"))

    return render_template("setup.html", form={})


@bp.route("/login", methods=["GET", "POST"])
def login():
    conn = get_db()
    if count_issuers(conn) == 0:
        return redirect(url_for("main.setup"))

    if is_authenticated():
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        if not _validate_csrf():
            flash("Invalid form token. Please try again.", "error")
            return render_template("login.html", username=""), 400

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        row = conn.execute(
            "SELECT * FROM issuers WHERE username = ?", (username,)
        ).fetchone()
        if row is None or not verify_password(row["password_hash"], password):
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username), 401

        session.clear()
        session["issuer_username"] = row["username"]
        session["issuer_display_name"] = row["display_name"]
        session["issuer_organization"] = row["organization"]
        session["csrf_token"] = secrets.token_urlsafe(32)
        return redirect(_safe_next_url(request.args.get("next")))

    return render_template("login.html", username="")


@bp.route("/logout", methods=["POST"])
def logout():
    if not _validate_csrf():
        abort(400)
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("main.index"))


# ---------------------------------------------------------------------------
# Protected issuer dashboard
# ---------------------------------------------------------------------------


@bp.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    records = fetch_all_certificates(conn)
    revocations = fetch_revocation_map(conn)
    chain_report = verify_chain(records)
    broken_ids = {b["certificate_id"] for b in chain_report["broken_records"]}

    enriched = []
    for rec in reversed(records):
        cid = rec["certificate_id"]
        if cid in broken_ids:
            status = "modified"
        elif cid.upper() in revocations:
            status = "revoked"
        else:
            status = "valid"
        enriched.append({**rec, "status": status, "revocation": revocations.get(cid.upper())})

    return render_template(
        "dashboard.html",
        certificates=enriched,
        chain_report=chain_report,
        default_date=date.today().isoformat(),
        default_org=session.get("issuer_organization", ""),
        stats={
            "total": len(records),
            "valid": sum(1 for c in enriched if c["status"] == "valid"),
            "revoked": sum(1 for c in enriched if c["status"] == "revoked"),
            "modified": sum(1 for c in enriched if c["status"] == "modified"),
        },
    )


# ---------------------------------------------------------------------------
# JSON APIs
# ---------------------------------------------------------------------------


@bp.route("/api/verify/<cert_id>", methods=["GET"])
def api_verify(cert_id: str):
    conn = get_db()
    result = _build_verification_result(conn, cert_id)
    status_code = 404 if result["status"] == "not_found" else (400 if result["status"] == "invalid" else 200)
    return jsonify(result), status_code


@bp.route("/api/chain/verify", methods=["GET"])
def api_verify_chain():
    conn = get_db()
    records = fetch_all_certificates(conn)
    report = verify_chain(records)
    return jsonify(report), 200


@bp.route("/api/certificates", methods=["GET"])
@api_login_required
def api_list_certificates():
    conn = get_db()
    query = request.args.get("q", "").strip().lower()
    records = fetch_all_certificates(conn)
    revocations = fetch_revocation_map(conn)
    chain_report = verify_chain(records)
    broken_ids = {b["certificate_id"] for b in chain_report["broken_records"]}

    items = []
    for rec in reversed(records):
        cid = rec["certificate_id"]
        if query:
            haystack = " ".join(
                [
                    rec["certificate_id"],
                    rec["recipient_name"],
                    rec["course_title"],
                    rec["issuing_org"],
                ]
            ).lower()
            if query not in haystack:
                continue

        if cid in broken_ids:
            status = "modified"
        elif cid.upper() in revocations:
            status = "revoked"
        else:
            status = "valid"

        items.append(
            {
                **rec,
                "status": status,
                "revocation": revocations.get(cid.upper()),
                "verify_url": url_for("main.verify_page", cert_id=cid),
                "certificate_url": url_for("main.certificate_view", cert_id=cid),
                "qr_url": url_for("main.certificate_qr", cert_id=cid),
            }
        )

    return jsonify({"certificates": items, "count": len(items), "chain_intact": chain_report["intact"]})


@bp.route("/api/certificates", methods=["POST"])
@api_login_required
def api_create_certificate():
    if not _validate_csrf():
        return jsonify({"error": "Invalid CSRF token.", "code": "csrf_invalid"}), 403

    payload = request.get_json(silent=True) or {}
    recipient_name = str(payload.get("recipient_name", "")).strip()
    course_title = str(payload.get("course_title", "")).strip()
    issuing_org = str(payload.get("issuing_org", "")).strip()
    issue_date_raw = str(payload.get("issue_date", "")).strip()

    errors: dict[str, str] = {}
    if not (2 <= len(recipient_name) <= 120):
        errors["recipient_name"] = "Recipient name must be 2–120 characters."
    if not (2 <= len(course_title) <= 160):
        errors["course_title"] = "Course or achievement must be 2–160 characters."
    if not (2 <= len(issuing_org) <= 120):
        errors["issuing_org"] = "Issuing organization must be 2–120 characters."

    issue_date = _validate_iso_date(issue_date_raw)
    if issue_date is None:
        errors["issue_date"] = "Issue date must be a valid YYYY-MM-DD date."

    if errors:
        return jsonify({"error": "Validation failed.", "fields": errors}), 400

    conn = get_db()
    record = _issue_certificate_record(
        conn,
        recipient_name=recipient_name,
        course_title=course_title,
        issuing_org=issuing_org,
        issue_date=issue_date,
        issuer_username=str(session["issuer_username"]),
    )
    cid = record["certificate_id"]
    return (
        jsonify(
            {
                "certificate": {
                    **record,
                    "status": "valid",
                    "verify_url": url_for("main.verify_page", cert_id=cid),
                    "certificate_url": url_for("main.certificate_view", cert_id=cid),
                    "qr_url": url_for("main.certificate_qr", cert_id=cid),
                },
                "message": "Certificate issued and linked to the ProofChain ledger.",
            }
        ),
        201,
    )


@bp.route("/api/certificates/<cert_id>/revoke", methods=["POST"])
@api_login_required
def api_revoke_certificate(cert_id: str):
    if not _validate_csrf():
        return jsonify({"error": "Invalid CSRF token.", "code": "csrf_invalid"}), 403

    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason", "")).strip() or "Revoked by issuing authority."
    if len(reason) > 240:
        return jsonify({"error": "Reason must be 240 characters or fewer."}), 400

    conn = get_db()
    record = fetch_certificate_by_id(conn, cert_id)
    if record is None:
        return jsonify({"error": "Certificate not found."}), 404

    existing = fetch_revocation(conn, record["certificate_id"])
    if existing is not None:
        return jsonify({"error": "Certificate is already revoked."}), 409

    revoked_at = _utc_now_iso()
    conn.execute(
        """
        INSERT INTO revocations (certificate_id, revoked_by, reason, revoked_at)
        VALUES (?, ?, ?, ?)
        """,
        (record["certificate_id"], str(session["issuer_username"]), reason, revoked_at),
    )
    conn.commit()
    return jsonify(
        {
            "message": "Certificate revoked. Original hash-linked record remains untouched.",
            "revocation": {
                "certificate_id": record["certificate_id"],
                "revoked_by": str(session["issuer_username"]),
                "reason": reason,
                "revoked_at": revoked_at,
            },
        }
    )


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------


@bp.app_errorhandler(404)
def not_found(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Resource not found."}), 404
    return render_template("error.html", code=404, title="Page Not Found", message="The certificate or page you requested could not be found."), 404


@bp.app_errorhandler(403)
def forbidden(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Forbidden."}), 403
    return render_template("error.html", code=403, title="Access Denied", message="You do not have permission to perform this action."), 403


@bp.app_errorhandler(500)
def server_error(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error."}), 500
    return render_template("error.html", code=500, title="Server Error", message="An unexpected error occurred. Please try again."), 500
