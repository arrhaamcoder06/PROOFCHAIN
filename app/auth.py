"""Issuer authentication helpers using Werkzeug password hashing and Flask sessions."""

from __future__ import annotations

from functools import wraps
from typing import Callable, TypeVar

from flask import jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

F = TypeVar("F", bound=Callable)


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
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
