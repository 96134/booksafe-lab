"""BookSafe Lab — a deliberately vulnerable, loopback-only teaching range.

Usage (from the ``02_实验源码`` directory):

    python -m booksafe_lab.app --mode vuln --port 8765 --db runtime/vuln.sqlite3 --reset
    python -m booksafe_lab.app --mode safe --port 8766 --db runtime/safe.sqlite3 --reset

The server always binds to 127.0.0.1.  The baseline exists only for authorized
offline comparison; do not expose it to a network or reuse its code in a real
application.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sqlite3
import threading
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import db, views


ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
COOKIE_NAME = "bs_session"
MAX_BODY_BYTES = 16_384
SAFE_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


@dataclass
class LabState:
    mode: str
    db_path: Path
    verbose: bool = False
    sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    lock: threading.RLock = field(default_factory=threading.RLock)

    def connect(self) -> sqlite3.Connection:
        return db.connect(self.db_path)

    def create_session(self, row: sqlite3.Row, old_id: str | None = None) -> str:
        """Store server-side identity; hardened mode rotates any old session id."""
        sid = secrets.token_urlsafe(32)
        user = {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "display_name": row["display_name"],
        }
        with self.lock:
            if old_id:
                self.sessions.pop(old_id, None)
            self.sessions[sid] = user
        return sid

    def session_user(self, sid: str | None) -> dict[str, Any] | None:
        if not sid:
            return None
        with self.lock:
            return dict(self.sessions[sid]) if sid in self.sessions else None


def authenticate(state: LabState, username: str, password: str) -> sqlite3.Row | None:
    """Authenticate a demo user; the SQL construction differs by profile.

    INTENTIONALLY VULNERABLE BASELINE (mode == "vuln"):
        f-string interpolation lets a crafted username change the WHERE clause.
    HARDENED PROFILE (mode == "safe"):
        the query text is a fixed string and all values are bound as data.
    """
    digest = db.password_digest(password)
    with state.connect() as conn:
        try:
            if state.mode == "vuln":
                sql = (
                    "SELECT id, username, role, display_name FROM users "
                    f"WHERE username = '{username}' AND password_hash = '{digest}'"
                )
                return conn.execute(sql).fetchone()
            return conn.execute(
                "SELECT id, username, role, display_name FROM users "
                "WHERE username = ? AND password_hash = ?",
                (username, digest),
            ).fetchone()
        except sqlite3.Error:
            # Keep the response generic while the baseline remains injectable.
            return None


class BookSafeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], state: LabState):
        self.state = state
        super().__init__(address, LabHandler)


class LabHandler(BaseHTTPRequestHandler):
    server: BookSafeServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        if self.server.state.verbose:
            super().log_message(fmt, *args)

    @property
    def state(self) -> LabState:
        return self.server.state

    # ---------------------------------------------------------------- helpers
    def _cookie_sid(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        morsel = jar.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _current_user(self) -> dict[str, Any] | None:
        return self.state.session_user(self._cookie_sid())

    def _session_cookie(self, sid: str) -> str:
        base = f"{COOKIE_NAME}={sid}; Path=/; Max-Age=3600"
        if self.state.mode == "safe":
            return base + "; HttpOnly; SameSite=Lax"
        return base

    def _expired_cookie(self) -> str:
        base = f"{COOKIE_NAME}=; Path=/; Max-Age=0"
        return base + ("; HttpOnly; SameSite=Lax" if self.state.mode == "safe" else "")

    def _send(
        self,
        status: int,
        body: bytes = b"",
        content_type: str = "text/html; charset=utf-8",
        headers: dict[str, str] | None = None,
        cookies: list[str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.state.mode == "safe":
            for key, value in SAFE_HEADERS.items():
                self.send_header(key, value)
        for cb in cookies or []:
            self.send_header("Set-Cookie", cb)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, status: int, text: str, cookies: list[str] | None = None) -> None:
        self._send(status, text.encode("utf-8"), cookies=cookies)

    def _redirect(self, location: str, cookies: list[str] | None = None) -> None:
        self._send(HTTPStatus.SEE_OTHER, headers={"Location": location}, cookies=cookies)

    def _read_form(self) -> dict[str, str] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length < 0 or length > MAX_BODY_BYTES:
            return None
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed = parse_qs(raw, keep_blank_values=True, max_num_fields=20)
        return {key: values[0] for key, values in parsed.items()}

    def _require_login(self) -> dict[str, Any] | None:
        user = self._current_user()
        if not user:
            self._redirect("/login")
            return None
        return user

    # ------------------------------------------------------------------- GET
    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        user = self._current_user()
        if path == "/":
            self._redirect("/books")
        elif path == "/healthz":
            payload = json.dumps({"status": "ok", "mode": self.state.mode}).encode()
            self._send(HTTPStatus.OK, payload, "application/json; charset=utf-8")
        elif path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
        elif path == "/books":
            notice = query.get("notice", [""])[0]
            with self.state.connect() as conn:
                books = conn.execute(
                    "SELECT b.id, b.title, b.author, b.price, b.description, u.display_name "
                    "FROM books b JOIN users u ON u.id = b.owner_id ORDER BY b.id DESC"
                ).fetchall()
            self._html(HTTPStatus.OK, views.books_page(self.state, user, books, notice if notice == "created" else ""))
        elif path == "/login":
            self._html(HTTPStatus.OK, views.login_page(self.state, user))
        elif path == "/new":
            if (login_user := self._require_login()) is not None:
                self._html(HTTPStatus.OK, views.new_book_page(self.state, login_user))
        elif path == "/admin":
            if not user:
                self._redirect("/login")
            elif user["role"] != "admin":
                self._html(HTTPStatus.FORBIDDEN, views.message_page(self.state, user, "拒绝访问", "403 · 无权访问", "当前会话不是管理员，无法打开受保护页面。"))
            else:
                with self.state.connect() as conn:
                    counts = {
                        "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                        "books": conn.execute("SELECT COUNT(*) FROM books").fetchone()[0],
                    }
                self._html(HTTPStatus.OK, views.admin_page(self.state, user, counts))
        else:
            self._html(HTTPStatus.NOT_FOUND, views.message_page(self.state, user, "页面不存在", "404 · 页面不存在", "请求的路径不在本地实验台中。"))

    def do_HEAD(self) -> None:
        self.do_GET()

    def _serve_static(self, relative: str) -> None:
        # Only two fixed basenames are served; no path traversal is possible.
        allowed = {"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8"}
        if relative not in allowed:
            self._send(HTTPStatus.NOT_FOUND, b"Not found", "text/plain; charset=utf-8")
            return
        data = (STATIC_DIR / relative).read_bytes()
        self._send(HTTPStatus.OK, data, allowed[relative])

    # ------------------------------------------------------------------ POST
    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        form = self._read_form()
        if form is None:
            self._html(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, views.message_page(self.state, self._current_user(), "请求过大", "413 · 请求过大", "提交的数据超过本地实验台限制。"))
            return
        if path == "/login":
            self._login(form)
        elif path == "/books/new":
            self._new_book(form)
        elif path == "/logout":
            old = self._cookie_sid()
            if old:
                with self.state.lock:
                    self.state.sessions.pop(old, None)
            self._redirect("/books", cookies=[self._expired_cookie()])
        else:
            self._html(HTTPStatus.NOT_FOUND, views.message_page(self.state, self._current_user(), "页面不存在", "404 · 页面不存在", "请求的路径不在本地实验台中。"))

    def _login(self, form: dict[str, str]) -> None:
        username = form.get("username", "")[:200]
        password = form.get("password", "")[:200]
        user = authenticate(self.state, username, password)
        if not user:
            message = "用户名或密码错误。请检查输入后重试。"
            self._html(HTTPStatus.UNAUTHORIZED, views.login_page(self.state, None, username, message))
            return
        old = self._cookie_sid()
        sid = self.state.create_session(user, old_id=old if self.state.mode == "safe" else None)
        target = "/admin" if user["role"] == "admin" else "/books"
        self._redirect(target, cookies=[self._session_cookie(sid)])

    def _new_book(self, form: dict[str, str]) -> None:
        user = self._require_login()
        if user is None:
            return
        values = {key: form.get(key, "") for key in ("title", "author", "price", "description")}
        title = values["title"].strip()
        author = values["author"].strip()
        description = values["description"].strip()
        error = ""
        if not title or not author:
            error = "书名和作者不能为空。"
        if len(title) > 300 or len(author) > 100 or len(description) > 800:
            error = "字段长度超出限制。"
        try:
            price_decimal = Decimal(values["price"])
            if not price_decimal.is_finite() or price_decimal <= 0 or price_decimal > Decimal("9999"):
                raise InvalidOperation
            price = float(price_decimal.quantize(Decimal("0.01")))
        except (InvalidOperation, ValueError):
            error = "售价应为 0.01 至 9999 之间的数字。"
            price = 0.0
        if error:
            self._html(HTTPStatus.BAD_REQUEST, views.new_book_page(self.state, user, error, values))
            return
        with self.state.connect() as conn:
            # Storage is parameterized in both profiles: only rendering differs.
            conn.execute(
                "INSERT INTO books(title, author, price, description, owner_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, datetime('now'))",
                (title, author, price, description, user["id"]),
            )
            conn.commit()
        self._redirect("/books?notice=created")


def make_server(mode: str, db_path: str | Path, host: str = "127.0.0.1", port: int = 0, reset: bool = False, verbose: bool = False) -> BookSafeServer:
    if mode not in {"vuln", "safe"}:
        raise ValueError("mode must be 'vuln' or 'safe'")
    if host != "127.0.0.1":
        raise ValueError("the teaching range only binds to 127.0.0.1")
    path = Path(db_path).resolve()
    db.init_database(path, reset=reset)
    return BookSafeServer((host, port), LabState(mode=mode, db_path=path, verbose=verbose))


def main() -> None:
    parser = argparse.ArgumentParser(description="BookSafe Lab loopback-only Web-security range")
    parser.add_argument("--mode", choices=["vuln", "safe"], default="vuln")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", default="runtime/booksafe.sqlite3")
    parser.add_argument("--reset", action="store_true", help="recreate the demo database before serving")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    state_path = Path(args.db)
    server = make_server(args.mode, state_path, port=args.port, reset=args.reset, verbose=args.verbose)
    mode_label = "A / VULNERABLE BASELINE — intentionally insecure" if args.mode == "vuln" else "B / HARDENED PROFILE"
    print(f"[BookSafe Lab] mode={args.mode} ({mode_label})")
    print(f"[BookSafe Lab] URL http://127.0.0.1:{server.server_address[1]}  db={state_path.resolve()}")
    print("[BookSafe Lab] press Ctrl+C to stop; this server is loopback-only.")
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\n[BookSafe Lab] stopping…")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
