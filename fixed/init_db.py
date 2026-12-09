"""Seed the hardened demo database.

Passwords are stored as bcrypt hashes (salted, adaptive cost). This mirrors
the vulnerable lab's user set so the before/after retest is directly comparable.
"""
import os
import sqlite3

import bcrypt

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

SEED_USERS = [
    ("admin", "SuperSecret123", "admin"),
    ("nuran", "password1", "user"),
    ("test", "qwerty", "user"),
]


def hash_pw(plain: str) -> bytes:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=12))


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
            password TEXT NOT NULL,  -- bcrypt hash
            role     TEXT NOT NULL DEFAULT 'user'
        )
        """
    )
    for username, password, role in SEED_USERS:
        cur.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, hash_pw(password).decode("utf-8"), role),
        )
    conn.commit()
    conn.close()
    print(f"Seeded {len(SEED_USERS)} users (bcrypt) into {DB_PATH}")


if __name__ == "__main__":
    main()
