"""A small notes API used to demonstrate secure coding and a DevSecOps CI/CD pipeline."""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
from functools import wraps

from flask import Flask, g, jsonify, request

log = logging.getLogger("notes_api")

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Resource-Policy": "same-origin",
}
MAX_TITLE, MAX_BODY = 120, 5000


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    candidate = hash_password(password, bytes.fromhex(salt_hex)).split("$")[1]
    return hmac.compare_digest(candidate, digest_hex)


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        DATABASE=os.environ.get("NOTES_DB", ":memory:"),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    app.config.update(config or {})
    tokens: dict[str, int] = {}  # demo token store: token -> user_id

    def db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = app.config.setdefault("_conn", sqlite3.connect(app.config["DATABASE"], check_same_thread=False))
            g.db.row_factory = sqlite3.Row
        return g.db

    with app.app_context():
        db().executescript(
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw TEXT);"
            "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, title TEXT, body TEXT);"
        )

    def require_auth(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            token = header.removeprefix("Bearer ").strip()
            uid = tokens.get(token) if token else None
            if uid is None:
                return jsonify(error="unauthorized"), 401
            g.user_id = uid
            return fn(*args, **kwargs)
        return wrapper

    @app.after_request
    def headers(resp):
        resp.headers.update(SECURITY_HEADERS)
        resp.headers.pop("Server", None)
        return resp

    @app.errorhandler(413)
    def too_large(_):
        return jsonify(error="payload too large"), 413

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.post("/register")
    def register():
        data = request.get_json(silent=True) or {}
        user, pw = str(data.get("username", "")), str(data.get("password", ""))
        if not (3 <= len(user) <= 32 and user.isalnum()) or len(pw) < 12:
            return jsonify(error="username 3-32 alphanumeric; password >= 12 chars"), 400
        try:
            db().execute("INSERT INTO users (username, pw) VALUES (?, ?)", (user, hash_password(pw)))
            db().commit()
        except sqlite3.IntegrityError:
            return jsonify(error="username unavailable"), 409
        log.info("user registered", extra={"user": user})
        return jsonify(status="created"), 201

    @app.post("/login")
    def login():
        data = request.get_json(silent=True) or {}
        row = db().execute("SELECT id, pw FROM users WHERE username = ?", (str(data.get("username", "")),)).fetchone()
        if not row or not verify_password(str(data.get("password", "")), row["pw"]):
            log.warning("failed login")  # never log the supplied password
            return jsonify(error="invalid credentials"), 401
        token = secrets.token_urlsafe(32)
        tokens[token] = row["id"]
        return jsonify(token=token)

    @app.get("/notes")
    @require_auth
    def list_notes():
        rows = db().execute("SELECT id, title, body FROM notes WHERE owner = ?", (g.user_id,)).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/notes")
    @require_auth
    def add_note():
        data = request.get_json(silent=True) or {}
        title, body = str(data.get("title", "")).strip(), str(data.get("body", ""))
        if not title or len(title) > MAX_TITLE or len(body) > MAX_BODY:
            return jsonify(error=f"title 1-{MAX_TITLE} chars, body <= {MAX_BODY} chars"), 400
        cur = db().execute("INSERT INTO notes (owner, title, body) VALUES (?, ?, ?)", (g.user_id, title, body))
        db().commit()
        return jsonify(id=cur.lastrowid), 201

    @app.get("/notes/<int:note_id>")
    @require_auth
    def get_note(note_id: int):
        # Object-level authorization (OWASP API1: BOLA): filter by owner, return 404 not 403
        row = db().execute("SELECT id, title, body FROM notes WHERE id = ? AND owner = ?",
                           (note_id, g.user_id)).fetchone()
        if not row:
            return jsonify(error="not found"), 404
        return jsonify(dict(row))

    return app
