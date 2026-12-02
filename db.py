"""Database layer: SQLite schema, connection handling, and pre-seeded test data."""

import sqlite3
from pathlib import Path

from flask import current_app, g
from werkzeug.security import generate_password_hash

# SR-02: passwords are stored only as salted PBKDF2-SHA256 hashes (600,000 iterations,
# random 16-byte salt per password). PBKDF2 is used instead of scrypt because it is
# available in every Python build on Windows, macOS and Linux.
PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('student', 'admin')),
    name          TEXT    NOT NULL,
    email         TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS grades (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course     TEXT    NOT NULL,
    grade      TEXT    NOT NULL
);

-- Server-side session store. Only a SHA-256 digest of each session ID is stored,
-- so a leaked database does not hand out usable session cookies.
CREATE TABLE IF NOT EXISTS sessions (
    id_hash    TEXT PRIMARY KEY,
    user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,  -- NULL = anonymous (pre-login)
    csrf_token TEXT NOT NULL,
    created_at REAL NOT NULL                                     -- Unix time the session was issued
);
"""

# Pre-seeded test accounts (also listed in README.md).
SEED_USERS = [
    # username, password, role, name, email
    ("user1", "User1Pass!", "student", "Alex Rivera", "alex.rivera@example.edu"),
    ("user2", "User2Pass!", "student", "Jordan Lee", "jordan.lee@example.edu"),
    ("admin", "AdminPass!", "admin", "Portal Administrator", "admin@example.edu"),
]

SEED_GRADES = {
    "user1": [("CS 456 Modern Cybersecurity", "A"), ("CS 457 Computer Networks", "B+"), ("MATH 301 Linear Algebra", "A-")],
    "user2": [("CS 456 Modern Cybersecurity", "B"), ("CS 370 Operating Systems", "A-"), ("STAT 315 Statistics", "C+")],
}


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    """Return the SQLite connection for the current request (one per request)."""
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(path):
    """Create the schema and seed test data if the database is empty."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            for username, password, role, name, email in SEED_USERS:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, name, email) VALUES (?, ?, ?, ?, ?)",
                    (username, generate_password_hash(password, method=PASSWORD_HASH_METHOD), role, name, email),
                )
            for username, rows in SEED_GRADES.items():
                student_id = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()[0]
                conn.executemany(
                    "INSERT INTO grades (student_id, course, grade) VALUES (?, ?, ?)",
                    [(student_id, course, grade) for course, grade in rows],
                )
        conn.commit()
    finally:
        conn.close()


def init_app(app):
    init_db(app.config["DATABASE"])
    app.teardown_appcontext(close_db)
