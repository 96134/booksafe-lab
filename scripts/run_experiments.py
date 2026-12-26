"""Replay the report's HTTP-level control experiments and write evidence JSON.

Run from ``02_实验源码``:

    python scripts/run_experiments.py

Only ephemeral servers on 127.0.0.1 and fresh SQLite files are used.
"""

from __future__ import annotations

import http.client
import json
import platform
import sqlite3
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode


SOURCE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOURCE_ROOT))
from booksafe_lab.app import make_server  # noqa: E402


RESULT_ROOT = SOURCE_ROOT.parent / "03_实验结果" / "data"
RUNTIME = SOURCE_ROOT / "runtime" / "http-evidence"
RESULT_ROOT.mkdir(parents=True, exist_ok=True)
RUNTIME.mkdir(parents=True, exist_ok=True)

SQLI = "' OR '1'='1' -- "
XSS = (
    "安全测试书目<script>document.getElementById('proof').textContent="
    "'XSS 已执行：攻击脚本篡改了页面内容';"
    "document.getElementById('proof').style.display='block'</script>"
)


class Lab:
    def __init__(self, mode: str):
        self.mode = mode
        self.case_dir = RUNTIME / f"{mode}-{uuid.uuid4().hex[:8]}"
        self.case_dir.mkdir(parents=True)
        self.httpd = make_server(mode, self.case_dir / f"{mode}.sqlite3", port=0, reset=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    def request(self, method: str, path: str, form: dict[str, str] | None = None, cookie: str | None = None):
        body = urlencode(form).encode("utf-8") if form is not None else None
        headers = {}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        started = time.perf_counter()
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return response.status, {k.lower(): v for k, v in response.getheaders()}, raw.decode("utf-8"), elapsed_ms
        finally:
            conn.close()


def cookie_pair(headers: dict[str, str]) -> str:
    return headers.get("set-cookie", "").split(";", 1)[0]


def describe_login(lab: Lab, username: str, password: str, follow_path: str | None = None) -> dict:
    status, headers, body, elapsed = lab.request(
        "POST", "/login", {"username": username, "password": password}
    )
    cookie = cookie_pair(headers)
    result = {
        "request": f"POST /login username={username!r} password={'<empty>' if password == '' else '<provided>'}",
        "http_status": status,
        "location": headers.get("location"),
        "set_cookie": headers.get("set-cookie", "<absent>"),
        "elapsed_ms": elapsed,
        "body_has_error": "用户名或密码错误" in body,
    }
    if follow_path and status == 303 and cookie:
        page_status, page_headers, page_body, page_ms = lab.request("GET", follow_path, cookie=cookie)
        result["followup"] = {
            "path": follow_path,
            "http_status": page_status,
            "admin_console_heading": "管理员控制台" in page_body,
            "access_granted_text": "已获得管理员权限" in page_body,
            "elapsed_ms": page_ms,
        }
    return result


def describe_xss(lab: Lab) -> dict:
    status, headers, _, _ = lab.request("POST", "/login", {"username": "lin", "password": "Book@2026"})
    cookie = cookie_pair(headers)
    login_follow = lab.request("GET", "/books", cookie=cookie)
    assert status == 303 and login_follow[0] == 200 and cookie.startswith("bs_session=")
    post_status, post_headers, _, _ = lab.request(
        "POST",
        "/books/new",
        {"title": XSS, "author": "安全实验小组", "price": "12.50", "description": "存储型 XSS 课堂对照样例，非真实交易。"},
        cookie,
    )
    page_status, page_headers, body, elapsed = lab.request("GET", "/books", cookie=cookie)
    return {
        "request": f"POST /books/new title={XSS!r}",
        "publish_http_status": post_status,
        "publish_location": post_headers.get("location"),
        "books_http_status": page_status,
        "elapsed_ms": elapsed,
        "raw_script_tag_in_html": XSS in body,
        "escaped_script_tag_in_html": "&lt;script&gt;" in body,
        "proof_banner_in_html": 'id="proof"' in body,
        "content_security_policy": page_headers.get("content-security-policy", "<absent>"),
        "x_frame_options": page_headers.get("x-frame-options", "<absent>"),
        "x_content_type_options": page_headers.get("x-content-type-options", "<absent>"),
    }


def main() -> None:
    evidence = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": {
            "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version,
            "platform": platform.platform(),
        },
        "scope": "Only ephemeral ThreadingHTTPServer instances bound to 127.0.0.1; fresh fictional SQLite data.",
        "results": {},
    }
    labs = {}
    try:
        for mode in ("vuln", "safe"):
            labs[mode] = Lab(mode)
        v, s = labs["vuln"], labs["safe"]
        evidence["results"]["normal_login_member"] = {
            "vuln": describe_login(v, "lin", "Book@2026", "/books"),
            "safe": describe_login(s, "lin", "Book@2026", "/books"),
        }
        evidence["results"]["sqli_login_bypass"] = {
            "vuln": describe_login(v, SQLI, "", "/admin"),
            "safe": describe_login(s, SQLI, "", "/admin"),
        }
        evidence["results"]["wrong_password_control"] = {
            "vuln": describe_login(v, "lin", "wrong-password"),
            "safe": describe_login(s, "lin", "wrong-password"),
        }
        # Use fresh servers for XSS so the book count and session state are clean.
        for lab in labs.values():
            lab.close()
        labs = {mode: Lab(mode) for mode in ("vuln", "safe")}
        evidence["results"]["stored_xss"] = {
            "vuln": describe_xss(labs["vuln"]),
            "safe": describe_xss(labs["safe"]),
        }
        vs = evidence["results"]["stored_xss"]["vuln"]
        ss = evidence["results"]["stored_xss"]["safe"]
        assert evidence["results"]["sqli_login_bypass"]["vuln"]["followup"]["access_granted_text"]
        assert evidence["results"]["sqli_login_bypass"]["safe"]["http_status"] == 401
        assert "followup" not in evidence["results"]["sqli_login_bypass"]["safe"]
        assert vs["raw_script_tag_in_html"] and not ss["raw_script_tag_in_html"]
        assert ss["escaped_script_tag_in_html"] and ss["content_security_policy"] != "<absent>"
        evidence["verdict"] = "HTTP-level control experiments reproduced as expected."
        output = RESULT_ROOT / "http_evidence.json"
        output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[http-evidence] wrote {output}")
        for label, pair in evidence["results"].items():
            if label == "stored_xss":
                print(f"{label}: raw_script vuln={pair['vuln']['raw_script_tag_in_html']} safe={pair['safe']['raw_script_tag_in_html']}")
            else:
                print(f"{label}: vuln HTTP {pair['vuln']['http_status']} -> {pair['vuln'].get('location')} ; safe HTTP {pair['safe']['http_status']} -> {pair['safe'].get('location')}")
    finally:
        for lab in labs.values():
            try:
                lab.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
