"""Flask application factory for ProofChain."""

from __future__ import annotations

import logging
import os
import secrets
import sys
from pathlib import Path

from flask import Flask, current_app, request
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
    in_worker = (
        "workers" in sys.modules
        or _is_truthy(os.environ.get("PROOFCHAIN_USE_D1"))
        or bool(test_config and test_config.get("USE_D1"))
    )
    db_path = (
        os.environ.get("PROOFCHAIN_DATABASE_PATH", "").strip()
        or str(instance_path / "proofchain.db")
    )
    secure_cookies = (
        _is_truthy(os.environ.get("PROOFCHAIN_SESSION_COOKIE_SECURE"))
        or is_render
        or in_worker
    )
    trust_proxy = (
        _is_truthy(os.environ.get("PROOFCHAIN_TRUST_PROXY"))
        or is_render
    )

    secret_key = (
        os.environ.get("PROOFCHAIN_SECRET_KEY", "").strip()
        or (None if in_worker else _load_or_create_secret_key(instance_path))
    )

    app.config.from_mapping(
        SECRET_KEY=secret_key,
        DATABASE=db_path,
        USE_D1=in_worker,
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

    if not app.config.get("USE_D1"):
        init_db(app)

    @app.before_request
    def bind_worker_env():
        workers_env = request.environ.get("workers.env")
        if workers_env is not None:
            worker_secret = getattr(workers_env, "PROOFCHAIN_SECRET_KEY", None)
            if worker_secret:
                if current_app.config.get("SECRET_KEY") != worker_secret:
                    current_app.config["SECRET_KEY"] = str(worker_secret)
            elif not current_app.config.get("SECRET_KEY"):
                # Dev fallback only (in production PROOFCHAIN_SECRET_KEY must be set via wrangler secret)
                current_app.config["SECRET_KEY"] = secrets.token_hex(32)
            # Allow local HTTP testing under `pywrangler dev` while keeping HTTPS cookies in prod.
            if request.scheme == "http" and current_app.config.get("SESSION_COOKIE_SECURE"):
                current_app.config["SESSION_COOKIE_SECURE"] = False
            elif request.scheme == "https" and not current_app.config.get("SESSION_COOKIE_SECURE"):
                current_app.config["SESSION_COOKIE_SECURE"] = True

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
