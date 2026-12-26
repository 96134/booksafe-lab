"""Authorization, SQL-injection and stored-XSS regression tests for BookSafe Lab.

Run from ``02_实验源码``:

    python -m unittest discover -s tests -v

These are HTTP-level unit tests: every test starts an ephemeral server bound
to 127.0.0.1 with its own fresh SQLite database.
"""

from __future__ import annotations

import http.client
import secrets
import shutil
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode

from booksafe_lab.app import make_server


SQLI_USERNAME = "' OR '1'='1' -- "
XSS_TITLE = (
    "安全测试书目"
    "<script>document.getElementById('proof').textContent="
    "'XSS 已执行：攻击脚本篡改了页面内容';"
    "document.getElementById('proof').style.display='block'</script>"
)
# Keep ephemeral databases inside the workspace. Some managed Windows sandboxes
# deny SQLite file creation under AppData\Local\Temp even though tempfile can
# create the directory itself.
TEST_RUNTIME = Path(__file__).resolve().parent.parent / "runtime" / "unittest-tmp"
TEST_RUNTIME.mkdir(parents=True, exist_ok=True)


class LabServer:
    def __init__(self, mode: str, directory: str, reset: bool = True):
        self.httpd = make_server(mode, Path(directory) / f"{mode}.sqlite3", port=0, reset=reset)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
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
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, raw.decode("utf-8")
        finally:
            conn.close()

    def get(self, path: str, cookie: str | None = None):
        return self.request("GET", path, cookie=cookie)

    def post(self, path: str, form: dict[str, str], cookie: str | None = None):
        return self.request("POST", path, form, cookie)


def extract_cookie(headers: dict[str, str]) -> str:
    raw = headers.get("set-cookie", "")
    return raw.split(";", 1)[0] if raw else ""


class LabTestCase(unittest.TestCase):
    mode = "safe"

    def setUp(self) -> None:
        self._case_dir = TEST_RUNTIME / f"{self.__class__.__name__}-{secrets.token_hex(6)}"
        self._case_dir.mkdir(parents=True)
        self.lab = LabServer(self.mode, str(self._case_dir))

    def tearDown(self) -> None:
        self.lab.close()
        shutil.rmtree(self._case_dir, ignore_errors=True)

    def login(self, username: str, password: str) -> tuple[int, dict[str, str], str]:
        return self.lab.post("/login", {"username": username, "password": password})

    def publish(self, cookie: str, title: str) -> tuple[int, dict[str, str], str]:
        return self.lab.post(
            "/books/new",
            {"title": title, "author": "测试作者", "price": "19.90", "description": "自动化回归测试书目"},
            cookie=cookie,
        )


class SafeProfileTests(LabTestCase):
    mode = "safe"

    def test_01_health_reports_safe_mode(self) -> None:
        status, headers, body = self.lab.get("/healthz")
        self.assertEqual(status, 200)
        self.assertIn('"mode": "safe"', body)
        self.assertIn("application/json", headers["content-type"])

    def test_02_valid_member_login_reaches_market(self) -> None:
        status, headers, _ = self.login("lin", "Book@2026")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/books")
        cookie = extract_cookie(headers)
        self.assertTrue(cookie.startswith("bs_session="))
        status, _, body = self.lab.get("/books", cookie)
        self.assertEqual(status, 200)
        self.assertIn("林同学", body)

    def test_03_valid_admin_login_reaches_console(self) -> None:
        status, headers, _ = self.login("admin", "Admin#Lab2026")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/admin")
        status, _, body = self.lab.get("/admin", extract_cookie(headers))
        self.assertEqual(status, 200)
        self.assertIn('data-testid="session-username">admin<', body)

    def test_04_sqli_username_is_bound_as_data_and_rejected(self) -> None:
        status, headers, body = self.login(SQLI_USERNAME, "")
        self.assertEqual(status, 401)
        self.assertNotIn("set-cookie", headers)
        self.assertIn("用户名或密码错误", body)
        self.assertNotIn("管理员控制台", body)
        status, _, _ = self.lab.get("/admin")
        self.assertEqual(status, 303)

    def test_05_quote_and_comment_payload_is_rejected(self) -> None:
        status, _, body = self.login("lin' -- ", "anything")
        self.assertEqual(status, 401)
        self.assertIn("用户名或密码错误", body)

    def test_06_member_cannot_access_admin_console(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        status, _, body = self.lab.get("/admin", extract_cookie(headers))
        self.assertEqual(status, 403)
        self.assertIn("403", body)

    def test_07_admin_console_requires_session(self) -> None:
        status, headers, _ = self.lab.get("/admin")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/login")

    def test_08_stored_payload_is_html_escaped_at_output(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        cookie = extract_cookie(headers)
        status, _, _ = self.publish(cookie, XSS_TITLE)
        self.assertEqual(status, 303)
        status, headers, body = self.lab.get("/books", cookie)
        self.assertEqual(status, 200)
        self.assertNotIn(XSS_TITLE, body)
        self.assertIn("&lt;script&gt;document.getElementById(&#x27;proof&#x27;)", body)
        self.assertIn("&lt;/script&gt;", body)
        # Defense in depth: even if an inline script reached the page, CSP forbids it.
        self.assertIn("script-src 'self'", headers["content-security-policy"])
        self.assertNotIn("unsafe-inline", headers["content-security-policy"])

    def test_09_security_headers_on_responses(self) -> None:
        status, headers, _ = self.lab.get("/books")
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["referrer-policy"], "same-origin")
        self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])
        self.assertIn("object-src 'none'", headers["content-security-policy"])

    def test_10_hardened_cookie_flags(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        cookie = headers["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Path=/", cookie)

    def test_11_logout_invalidates_server_session(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        cookie = extract_cookie(headers)
        status, _, _ = self.lab.post("/logout", {}, cookie)
        self.assertEqual(status, 303)
        # Replaying the old cookie must no longer authenticate.
        status, headers, _ = self.lab.get("/new", cookie)
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/login")

    def test_12_invalid_price_is_rejected_without_insert(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        cookie = extract_cookie(headers)
        status, _, body = self.lab.post(
            "/books/new",
            {"title": "非法价格测试", "author": "测试", "price": "-3", "description": "不应入库"},
            cookie,
        )
        self.assertEqual(status, 400)
        self.assertIn("售价应为", body)
        _, _, books = self.lab.get("/books")
        self.assertNotIn("非法价格测试", books)

    def test_13_unknown_static_path_is_not_served(self) -> None:
        status, _, _ = self.lab.get("/static/../app.py")
        self.assertEqual(status, 404)

    def test_14_normal_publish_with_benign_data(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        cookie = extract_cookie(headers)
        status, headers, _ = self.publish(cookie, "操作系统概念（第9版）")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/books?notice=created")
        _, _, body = self.lab.get("/books", cookie)
        self.assertIn("操作系统概念（第9版）", body)
        self.assertIn("自动化回归测试书目", body)


class VulnerableProfileTests(LabTestCase):
    mode = "vuln"

    def test_01_health_reports_vulnerable_mode(self) -> None:
        status, _, body = self.lab.get("/healthz")
        self.assertEqual(status, 200)
        self.assertIn('"mode": "vuln"', body)

    def test_02_valid_member_login_still_works(self) -> None:
        status, headers, _ = self.login("lin", "Book@2026")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/books")
        self.assertTrue(extract_cookie(headers).startswith("bs_session="))

    def test_03_sqli_username_bypasses_login_as_admin(self) -> None:
        status, headers, _ = self.login(SQLI_USERNAME, "")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/admin")
        cookie = extract_cookie(headers)
        self.assertTrue(cookie.startswith("bs_session="))
        status, _, body = self.lab.get("/admin", cookie)
        self.assertEqual(status, 200)
        self.assertIn("管理员控制台", body)
        self.assertRegex(body, r'data-testid="session-username">admin<')
        self.assertIn("已获得管理员权限", body)

    def test_04_wrong_password_is_still_rejected(self) -> None:
        status, headers, body = self.login("lin", "wrong-password")
        self.assertEqual(status, 401)
        self.assertNotIn("set-cookie", headers)
        self.assertIn("用户名或密码错误", body)

    def test_05_sqli_succeeds_even_with_an_arbitrary_nonempty_password(self) -> None:
        # Comment truncation removes the digest predicate; this documents the
        # precise payload used in the report rather than testing other variants.
        status, headers, _ = self.lab.post("/login", {"username": "' OR '1'='1' -- ", "password": "x"})
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/admin")

    def test_06_stored_xss_payload_is_rendered_raw(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        cookie = extract_cookie(headers)
        status, _, _ = self.publish(cookie, XSS_TITLE)
        self.assertEqual(status, 303)
        status, headers, body = self.lab.get("/books", cookie)
        self.assertEqual(status, 200)
        self.assertIn(XSS_TITLE, body)
        self.assertNotIn("content-security-policy", headers)

    def test_07_baseline_lacks_hardening_headers_and_cookie_flags(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        self.assertNotIn("HttpOnly", headers["set-cookie"])
        self.assertNotIn("SameSite", headers["set-cookie"])
        _, page_headers, _ = self.lab.get("/books")
        self.assertNotIn("content-security-policy", page_headers)
        self.assertNotIn("x-frame-options", page_headers)

    def test_08_member_still_cannot_access_admin_normally(self) -> None:
        _, headers, _ = self.login("lin", "Book@2026")
        status, _, body = self.lab.get("/admin", extract_cookie(headers))
        self.assertEqual(status, 403)
        self.assertIn("403", body)


class LoopbackGuardTests(unittest.TestCase):
    def test_non_loopback_bind_is_refused(self) -> None:
        tmp = TEST_RUNTIME / f"guard-{secrets.token_hex(6)}"
        tmp.mkdir()
        with self.assertRaises(ValueError):
            make_server("vuln", tmp / "db.sqlite3", host="0.0.0.0", port=0)
        shutil.rmtree(tmp, ignore_errors=True)

    def test_invalid_mode_is_refused(self) -> None:
        tmp = TEST_RUNTIME / f"guard-{secrets.token_hex(6)}"
        tmp.mkdir()
        with self.assertRaises(ValueError):
            make_server("typo", tmp / "db.sqlite3", port=0)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
