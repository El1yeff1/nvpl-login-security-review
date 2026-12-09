"""
NVPL Login Security Review - VULNERABLE lab app.

WARNING: This application is INTENTIONALLY insecure for an authorized,
local-only security review. It must only ever be run on localhost in a lab.

Demonstrated weaknesses:
  #01 SQL Injection in POST /login (username concatenated into the query)
  #02 Unsalted MD5 password storage
  #03 No rate limiting / no brute-force protection
  #04 Username enumeration via distinct error messages
  #05 Security misconfiguration: debug=True, hardcoded SECRET_KEY,
      insecure session cookie (no HttpOnly / SameSite / Secure)
"""
import hashlib
import os
import sqlite3

from flask import Flask, g, redirect, render_template, request, session, url_for

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

app = Flask(__name__)
# Finding #05: hardcoded, guessable secret key committed to source control.
app.secret_key = "dev-secret-123"
# Finding #05: insecure cookie flags left at their insecure defaults.
app.config.update(
    SESSION_COOKIE_HTTPONLY=False,
    SESSION_COOKIE_SAMESITE=None,
    SESSION_COOKIE_SECURE=False,
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def md5_hex(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


@app.route("/")
def index():
    if session.get("user"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Finding #01: SQL Injection. User input is concatenated directly
        # into the SQL string via an f-string. The password is also hashed
        # with MD5 (Finding #02) before being placed in the query.
        pw_hash = md5_hex(password)
        query = (
            "SELECT id, username, role FROM users "
            f"WHERE username = '{username}' AND password = '{pw_hash}'"
        )

        db = get_db()
        cur = db.cursor()
        try:
            cur.execute(query)
            row = cur.fetchone()
        except sqlite3.Error as exc:
            # Finding #04 (variant): verbose SQL error leaked to the client.
            return render_template("login.html", error=f"SQL error: {exc}"), 500

        if row:
            session["user"] = row[1]
            session["role"] = row[2]
            return redirect(url_for("dashboard"))

        # Finding #04: username enumeration. The app first checks whether the
        # username exists and returns a DIFFERENT message than for a bad
        # password, letting an attacker enumerate valid accounts.
        cur.execute(f"SELECT 1 FROM users WHERE username = '{username}'")
        if cur.fetchone():
            error = "Yanlis sifre"           # "Wrong password" - user exists
        else:
            error = "Bele istifadeci yoxdur"  # "No such user" - user absent

    return render_template("login.html", error=error)


@app.route("/dashboard")
def dashboard():
    if not session.get("user"):
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html", user=session["user"], role=session.get("role", "user")
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    # Finding #05: debug mode (Werkzeug interactive debugger / RCE console)
    # enabled and bound only to localhost for the lab.
    app.run(host="127.0.0.1", port=5001, debug=True)
