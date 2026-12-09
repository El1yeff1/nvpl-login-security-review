"""
NVPL Login Security Review - FIXED / hardened lab app.

Addresses every finding from the vulnerable build:
  #01 SQL Injection        -> parameterized queries
  #02 MD5 password storage  -> bcrypt (salted, cost 12)
  #03 No brute-force limit  -> progressive delay + soft lock keyed on account+IP
  #04 Username enumeration  -> single generic error message, constant-ish timing
  #05 Misconfiguration      -> debug off, SECRET_KEY from env, secure cookie flags,
                               per-session CSRF token
"""
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from collections import defaultdict

import bcrypt
from flask import (Flask, abort, g, redirect, render_template, request,
                   session, url_for)

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

app = Flask(__name__)
# Fix #05: secret key from environment; a random one is generated for the lab
# run if the variable is unset, so no secret is ever hardcoded in source.
app.secret_key = os.environ.get("NVPL_SECRET_KEY") or secrets.token_hex(32)
# Fix #05: hardened cookie flags. SECURE is driven by env so the lab can run
# over plain HTTP on localhost while production stays HTTPS-only.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("NVPL_COOKIE_SECURE", "0") == "1",
)

# --- Fix #03: brute-force protection state (in-memory for the lab) ----------
# A production system would use Redis/DB with TTLs. The algorithm is the point.
FAIL_THRESHOLD = 5          # free attempts before delay kicks in
LOCK_THRESHOLD = 10         # soft-lock after this many fails in the window
WINDOW_SECONDS = 15 * 60    # sliding window length
LOCK_SECONDS = 15 * 60      # soft-lock duration
_attempts = defaultdict(list)   # key -> list[timestamp] of recent failures
_locked_until = {}              # key -> unix ts until which the key is locked


def _client_ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr or "?").split(",")[0].strip()


def _key(username: str) -> str:
    # Keyed on account + IP so one noisy IP cannot lock a real user globally,
    # and a single account is still protected per source.
    return f"{username.lower()}|{_client_ip()}"


def _prune(key: str) -> None:
    cutoff = time.time() - WINDOW_SECONDS
    _attempts[key] = [t for t in _attempts[key] if t > cutoff]


def _recent_failures(key: str) -> int:
    _prune(key)
    return len(_attempts[key])


def _progressive_delay(fails: int) -> float:
    # No delay for the first FAIL_THRESHOLD attempts (covers a real user who
    # mistypes a couple of times), then exponential backoff capped at 8s.
    if fails < FAIL_THRESHOLD:
        return 0.0
    return min(8.0, 0.5 * (2 ** (fails - FAIL_THRESHOLD)))


def _register_failure(key: str) -> None:
    _attempts[key].append(time.time())
    if _recent_failures(key) >= LOCK_THRESHOLD:
        _locked_until[key] = time.time() + LOCK_SECONDS


def _register_success(key: str) -> None:
    _attempts.pop(key, None)
    _locked_until.pop(key, None)


# --- DB helpers -------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# --- Fix #05: CSRF token ----------------------------------------------------
def csrf_token() -> str:
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def check_csrf() -> None:
    sent = request.form.get("_csrf", "")
    expected = session.get("_csrf", "")
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "CSRF token missing or invalid")


GENERIC_ERROR = "İstifadəçi adı və ya şifrə yanlışdır"  # Fix #04: one message


@app.route("/")
def index():
    if session.get("user"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        check_csrf()  # Fix #05
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        key = _key(username)

        now = time.time()
        if _locked_until.get(key, 0) > now:
            wait = int(_locked_until[key] - now)
            return (
                render_template(
                    "login.html",
                    error=f"Çox sayda uğursuz cəhd. {wait // 60 + 1} dəqiqə sonra yenidən cəhd edin.",
                ),
                429,
            )

        # Fix #03: apply the progressive delay BEFORE processing the attempt.
        delay = _progressive_delay(_recent_failures(key))
        if delay:
            time.sleep(delay)

        # Fix #01: parameterized query. User input is bound, never concatenated.
        db = get_db()
        cur = db.cursor()
        cur.execute(
            "SELECT id, username, role, password FROM users WHERE username = ?",
            (username,),
        )
        row = cur.fetchone()

        # Fix #02 + #04: always run a bcrypt check (even for unknown users,
        # against a dummy hash) so timing and the error message do not reveal
        # whether the account exists.
        dummy = b"$2b$12$" + b"C" * 53
        stored = row[3].encode("utf-8") if row else dummy
        try:
            ok = bcrypt.checkpw(password.encode("utf-8"), stored)
        except ValueError:
            ok = False

        if row and ok:
            _register_success(key)
            session.clear()
            session["user"] = row[1]
            session["role"] = row[2]
            return redirect(url_for("dashboard"))

        _register_failure(key)
        error = GENERIC_ERROR  # Fix #04: identical for bad user and bad password

    return render_template("login.html", error=error)


@app.route("/dashboard")
def dashboard():
    if not session.get("user"):
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html", user=session["user"], role=session.get("role", "user")
    )


@app.route("/logout", methods=["POST", "GET"])
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    # Fix #05: debug disabled.
    app.run(host="127.0.0.1", port=5002, debug=False)
