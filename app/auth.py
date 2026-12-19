"""Issuer authentication helpers using salted PBKDF2-HMAC-SHA256 and Flask sessions."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from functools import wraps
from typing import Callable, TypeVar

from flask import jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash

F = TypeVar("F", bound=Callable)

PBKDF2_ITERATIONS = 20_000
_SALT_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _pbkdf2_sha256(password: str, salt: str, iterations: int) -> str:
    """Pure-Python RFC 2898 PBKDF2-HMAC-SHA256 (works in CPython and Pyodide/Workers)."""
    if hasattr(hashlib, "pbkdf2_hmac"):
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations,
        ).hex()

    pw_bytes = password.encode("utf-8")
    salt_bytes = salt.encode("utf-8")
    prf = lambda msg: hmac.new(pw_bytes, msg, hashlib.sha256).digest()
    u = prf(salt_bytes + b"\x00\x00\x00\x01")
    out = bytearray(u)
    for _ in range(1, iterations):
        u = prf(u)
        for i in range(32):
            out[i] ^= u[i]
    return bytes(out).hex()


def hash_password(password: str) -> str:
    salt = "".join(secrets.choice(_SALT_CHARS) for _ in range(16))
    digest = _pbkdf2_sha256(password, salt, PBKDF2_ITERATIONS)
    return f"pbkdf2:sha256:{PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(password_hash: str, password: str) -> bool:
    if password_hash.startswith("pbkdf2:sha256:"):
        try:
            method, salt, expected = password_hash.split("$", 2)
            iterations = int(method.split(":")[2])
        except ValueError:
            return False
        actual = _pbkdf2_sha256(password, salt, iterations)
        return hmac.compare_digest(actual, expected)
    return check_password_hash(password_hash, password)


def is_authenticated() -> bool:
    return bool(session.get("issuer_username"))


def login_required(view: F) -> F:
    """Protect HTML issuer pages; redirect unauthenticated users to login."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not is_authenticated():
            return redirect(url_for("main.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped  # type: ignore[return-value]


def api_login_required(view: F) -> F:
    """Protect JSON issuer API routes; return 401 when unauthenticated."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not is_authenticated():
            return (
                jsonify(
                    {
                        "error": "Authentication required.",
                        "code": "unauthorized",
                    }
                ),
                401,
            )
        return view(*args, **kwargs)

    return wrapped  # type: ignore[return-value]
