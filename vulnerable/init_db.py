"""Seed the intentionally vulnerable demo database.

Passwords are stored as UNSALTED MD5 hashes on purpose (Finding #02).
This is a deliberately insecure lab artifact. Do NOT reuse in production.
"""
import hashlib
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

SEED_USERS = [
    # (username, plaintext_password, role)
    ("admin", "SuperSecret123", "admin"),
    ("nuran", "password1", "user"),
    ("test", "qwerty", "user"),
]


def md5_hex(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def main() -> None:
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,  -- unsalted MD5 (insecure, on purpose)
            role     TEXT NOT NULL DEFAULT 'user'
        )
        """
    )
    for username, password, role in SEED_USERS:
        cur.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, md5_hex(password), role),
        )
    conn.commit()
    conn.close()
    print(f"Seeded {len(SEED_USERS)} users into {DB_PATH}")


if __name__ == "__main__":
    main()
