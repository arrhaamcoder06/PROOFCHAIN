"""Cloudflare Python Worker entrypoint for ProofChain."""

from __future__ import annotations

import importlib.util
import secrets
import sys
from pathlib import Path

from workers import WorkerEntrypoint, wsgi

_HERE = Path(__file__).resolve().parent
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

try:
    from app import create_app
except ImportError:
    # When Wrangler sets `app/` as the bundle root, load `_HERE` as package `app`
    # so relative imports (`from .db import ...`) and Flask `templates/`/`static/` work.
    spec = importlib.util.spec_from_file_location(
        "app",
        str(_HERE / "__init__.py"),
        submodule_search_locations=[str(_HERE)],
    )
    assert spec is not None and spec.loader is not None
    pkg = importlib.util.module_from_spec(spec)
    sys.modules["app"] = pkg
    spec.loader.exec_module(pkg)
    create_app = pkg.create_app

app = create_app({"USE_D1": True})


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        # Populate SECRET_KEY before Flask opens the session cookie.
        # In production, set PROOFCHAIN_SECRET_KEY via `wrangler secret put`.
        secret = getattr(self.env, "PROOFCHAIN_SECRET_KEY", None)
        if secret:
            app.config["SECRET_KEY"] = str(secret)
        elif not app.config.get("SECRET_KEY"):
            app.config["SECRET_KEY"] = secrets.token_hex(32)
        return await wsgi.fetch(app, request, self.env)
