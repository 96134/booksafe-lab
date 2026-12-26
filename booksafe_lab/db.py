"""SQLite schema and deterministic seed data for BookSafe Lab.

The password digest in the classroom range intentionally uses SHA-256 so that
both modes can share the same demo data and differ only in the query/render
paths under test.  A real system must use a slow, salted password KDF.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


DEMO_USERS = (
    # username, password (documented lab credential), role, display name
    ("admin", "Admin#Lab2026", "admin", "系统管理员"),
    ("lin", "Book@2026", "member", "林同学"),
    ("guo", "Quiet#2026", "member", "郭同学"),
)

DEMO_BOOKS = (
    ("计算机网络基础（第3版）", "陈明", 28.50, "章节笔记齐全，适合期末复习。", "guo"),
    ("数据库原理与实践", "周岚", 32.00, "含 SQL 练习册，封面有少量铅笔标记。", "lin"),
    ("Python 程序设计与应用", "许宁", 25.00, "课程实验常用参考书，附思维导图。", "guo"),
    ("算法思维训练", "赵青", 18.80, "题解思路清晰，适合入门阶段阅读。", "lin"),
)


def password_digest(password: str) -> str:
    """Return the demo-only deterministic digest used by both profiles."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_database(db_path: str | Path, reset: bool = False) -> None:
    """Create the two tables and seed fictional demo records when needed."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if reset and path.exists():
        path.unlink()
    with connect(path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
                display_name TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS books (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                author TEXT NOT NULL,
                price REAL NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                owner_id INTEGER NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL
            );
            """
        )
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            conn.executemany(
                "INSERT INTO users(username, password_hash, role, display_name) "
                "VALUES (?, ?, ?, ?)",
                [
                    (name, password_digest(password), role, display)
                    for name, password, role, display in DEMO_USERS
                ],
            )
        book_count = conn.execute("SELECT COUNT(*) FROM books").fetchone()[0]
        if book_count == 0:
            owner_ids = {
                row["username"]: row["id"]
                for row in conn.execute("SELECT id, username FROM users").fetchall()
            }
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            conn.executemany(
                "INSERT INTO books(title, author, price, description, owner_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (title, author, price, description, owner_ids[owner], stamp)
                    for title, author, price, description, owner in DEMO_BOOKS
                ],
            )
        conn.commit()
