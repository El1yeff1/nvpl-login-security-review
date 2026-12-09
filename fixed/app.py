"""
NVPL Login Security Review - FIXED / hardened lab app.

Addresses every finding from the vulnerable build:
  #01 SQL Injection        -> parameterized queries
  #02 MD5 password storage  -> bcrypt (salted, cost 12)
  #03 No brute-force limit  -> progressive delay + soft lock (account+IP and IP)
  #04 Username enumeration  -> single generic message for ALL failures,
                               including rate-limit/lockout (same status + body)
  #05 Misconfiguration      -> debug off, SECRET_KEY from env, secure cookie flags,
                               per-session CSRF token
"""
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

# --- Fix #03 + #04: brute-force protection without username enumeration --------
# Failures are tracked on BOTH (account+IP) and (IP-only) keys. Soft-lock of an
# account also soft-locks the IP, so every username from that IP gets the SAME
# status code and the SAME body. Wait times are never echoed to the client.
FAIL_THRESHOLD = 5
LOCK_THRESHOLD = 10
WINDOW_SECONDS = 15 * 60
LOCK_SECONDS = 15 * 60
_attempts = defaultdict(list)
_locked_until = {}

# Fix #04 (timing): a VALID bcrypt hash with the same work factor as
# real user hashes (cost 12). Used when the username does not exist so
# bcrypt.checkpw always performs a full verify and response times match.
DUMMY_HASH = bcrypt.hashpw(b"__nvpl_dummy__", bcrypt.gensalt(rounds=12))


# Fix #04: ONE message for wrong password, unknown user, AND rate-limit/lockout.
GENERIC_ERROR = "İstifadəçi adı və ya şifrə yanlışdır"


def _client_ip() -> str:
    # IMPORTANT: do NOT trust X-Forwarded-For by default. An attacker can set
    # that header on every request and bypass account+IP rate limiting.
    # If this app sits behind a reverse proxy, use Werkzeug ProxyFix with an
    # explicit trusted hop count, e.g.:
    #   from werkzeug.middleware.proxy_fix import ProxyFix
    #   app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
    # and then read request.remote_addr (which ProxyFix rewrites from the
    # trusted proxy). Blindly parsing X-Forwarded-For is unsafe.
    return request.remote_addr or "?"


def _account_key(username: str) -> str:
    return f"{username.lower()}|{_client_ip()}"


def _ip_key() -> str:
    return f"*|{_client_ip()}"


def _prune(key: str) -> None:
    cutoff = time.time() - WINDOW_SECONDS
    _attempts[key] = [t for t in _attempts[key] if t > cutoff]


def _recent_failures(key: str) -> int:
    _prune(key)
    return len(_attempts[key])


def _progressive_delay(fails: int) -> float:
    if fails < FAIL_THRESHOLD:
        return 0.0
    return min(8.0, 0.5 * (2 ** (fails - FAIL_THRESHOLD)))


def _is_locked(*keys: str) -> bool:
    now = time.time()
    return any(_locked_until.get(k, 0) > now for k in keys)


def _register_failure(account_key: str) -> None:
    now = time.time()
    ipk = _ip_key()
    for key in (account_key, ipk):
        _attempts[key].append(now)
        if _recent_failures(key) >= LOCK_THRESHOLD:
            # Soft-lock BOTH the account key and the IP so every username
            # from this IP receives an identical lockout response.
            _locked_until[account_key] = now + LOCK_SECONDS
            _locked_until[ipk] = now + LOCK_SECONDS


def _register_success(account_key: str) -> None:
    _attempts.pop(account_key, None)
    _locked_until.pop(account_key, None)
    # Do NOT clear the IP lock here — otherwise a locked IP could be unlocked
    # by guessing a different username. IP lock expires by TTL.


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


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


def _auth_failure_response(*, rate_limited: bool):
    """Identical body for every auth failure. Status 429 only when the IP
    (or this account) is soft-locked — and that status is the same for every
    username from that IP, so it does not enumerate accounts."""
    status = 429 if rate_limited else 200
    return render_template("login.html", error=GENERIC_ERROR), status


@app.route("/")
def index():
    if session.get("user"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        account_key = _account_key(username)
        ip_key = _ip_key()

        # Fix #04: lockout check uses account OR IP. If the IP is locked
        # (because any account on it hit the threshold), EVERY username gets
        # the same 429 + GENERIC_ERROR response — no distinct lock text.
        if _is_locked(account_key, ip_key):
            return _auth_failure_response(rate_limited=True)

        # Progressive delay = max of account and IP failure counts.
        delay = max(
            _progressive_delay(_recent_failures(account_key)),
            _progressive_delay(_recent_failures(ip_key)),
        )
        if delay:
            time.sleep(delay)

        # Fix #01: parameterized query.
        db = get_db()
        cur = db.cursor()
        cur.execute(
            "SELECT id, username, role, password FROM users WHERE username = ?",
            (username,),
        )
        row = cur.fetchone()

        # Fix #02 + #04: always run a full bcrypt verify. Unknown usernames use
        # DUMMY_HASH (valid, cost 12) so timing matches the real-user path and
        # does not enumerate accounts.
        stored = row[3].encode("utf-8") if row else DUMMY_HASH
        ok = bcrypt.checkpw(password.encode("utf-8"), stored)

        if row and ok:
            _register_success(account_key)
            session.clear()
            session["user"] = row[1]
            session["role"] = row[2]
            return redirect(url_for("dashboard"))

        _register_failure(account_key)
        # After registering, if we just crossed into soft-lock, still return the
        # same generic body (status 429 once locked so brute-force tools see it,
        # but identical for every username from this IP).
        if _is_locked(account_key, ip_key):
            return _auth_failure_response(rate_limited=True)
        return _auth_failure_response(rate_limited=False)

    return render_template("login.html", error=error)


@app.route("/dashboard")
def dashboard():
    if not session.get("user"):
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html", user=session["user"], role=session.get("role", "user")
    )


@app.route("/__lab_reset_limits__", methods=["POST"])
def lab_reset_limits():
    """Lab-only: clear in-memory rate-limit state so timing tests can
    measure the bcrypt path without soft-lock short-circuits.
    Disabled unless NVPL_LAB_RESET=1 (returns 404 otherwise)."""
    if os.environ.get("NVPL_LAB_RESET") != "1":
        abort(404)
    _attempts.clear()
    _locked_until.clear()
    return ("ok", 200)


@app.route("/logout", methods=["POST", "GET"])
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    # Fix #05: debug disabled.
    app.run(host="127.0.0.1", port=5002, debug=False)
