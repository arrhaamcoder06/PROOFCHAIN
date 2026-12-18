"""Flask application factory for ProofChain."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from .db import close_db, init_db
from .routes import bp


def _is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _load_or_create_secret_key(instance_path: Path) -> str:
    env_key = os.environ.get("PROOFCHAIN_SECRET_KEY", "").strip()
    if env_key:
        return env_key

    instance_path.mkdir(parents=True, exist_ok=True)
    key_file = instance_path / ".secret_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    instance_path = Path(app.instance_path)

    is_render = _is_truthy(os.environ.get("RENDER"))
    db_path = (
        os.environ.get("PROOFCHAIN_DATABASE_PATH", "").strip()
        or str(instance_path / "proofchain.db")
    )
    secure_cookies = (
        _is_truthy(os.environ.get("PROOFCHAIN_SESSION_COOKIE_SECURE"))
        or is_render
    )
    trust_proxy = (
        _is_truthy(os.environ.get("PROOFCHAIN_TRUST_PROXY"))
        or is_render
    )

    app.config.from_mapping(
        SECRET_KEY=_load_or_create_secret_key(instance_path),
        DATABASE=db_path,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure_cookies,
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    )

    if test_config is not None:
        app.config.update(test_config)

    if not app.config.get("TESTING"):
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
        if not os.environ.get("PROOFCHAIN_SECRET_KEY", "").strip() and is_render:
            app.logger.warning(
                "PROOFCHAIN_SECRET_KEY is not set; using local instance/.secret_key fallback."
            )

    if trust_proxy:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)  # type: ignore[method-assign]

    init_db(app)
    app.teardown_appcontext(close_db)
    app.register_blueprint(bp)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'self'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        return response

    return app
