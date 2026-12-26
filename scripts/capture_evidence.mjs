#!/usr/bin/env node
/**
 * Drive a real headless Chrome through the authorized loopback lab and save
 * original screenshots + browser-side evidence.
 *
 * Requires Node.js >= 22 (built-in WebSocket/fetch) and a local Chrome/Edge.
 * Usage from 02_实验源码:
 *   BOOKSAFE_PYTHON=/path/to/python node scripts/capture_evidence.mjs
 * Optional: CHROME_PATH, BOOKSAFE_VULN_PORT, BOOKSAFE_SAFE_PORT
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SOURCE_ROOT = path.resolve(HERE, "..");
const BUNDLE_ROOT = path.resolve(SOURCE_ROOT, "..");
const RESULT_ROOT = path.join(BUNDLE_ROOT, "03_实验结果");
const SCREENSHOT_DIR = path.join(RESULT_ROOT, "screenshots");
const DATA_DIR = path.join(RESULT_ROOT, "data");
const RUNTIME = path.join(SOURCE_ROOT, "runtime", "capture");
fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(RUNTIME, { recursive: true });

const PYTHON = process.env.BOOKSAFE_PYTHON || "python";
const VULN_PORT = Number(process.env.BOOKSAFE_VULN_PORT || 8765);
const SAFE_PORT = Number(process.env.BOOKSAFE_SAFE_PORT || 8766);
const WIDTH = 1200;
const HEIGHT = 820;
const SQLI = "' OR '1'='1' -- ";
const XSS =
  "安全测试书目" +
  "<script>document.getElementById('proof').textContent=" +
  "'XSS 已执行：攻击脚本篡改了页面内容';" +
  "document.getElementById('proof').style.display='block'</script>";

const chromeCandidates = [
  process.env.CHROME_PATH,
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].filter(Boolean);
const chromePath = chromeCandidates.find((p) => fs.existsSync(p));
if (!chromePath) throw new Error("Chrome/Edge not found; set CHROME_PATH");

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function stopChild(child, graceMs = 4000) {
  if (!child || child.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
      resolve();
    }, graceMs);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    try { child.kill(); } catch { clearTimeout(timer); resolve(); }
  });
}

async function waitForHttp(url, attempts = 80) {
  let lastError;
  for (let i = 0; i < attempts; i++) {
    try {
      const response = await fetch(url);
      if (response.ok) return await response.json();
    } catch (error) {
      lastError = error;
    }
    await sleep(100);
  }
  throw new Error(`Service did not start at ${url}: ${lastError}`);
}

class CDP {
  constructor(url) {
    this.url = url;
    this.id = 0;
    this.pending = new Map();
    this.waiters = [];
    this.events = [];
  }
  async open() {
    this.ws = new WebSocket(this.url);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", (e) => reject(new Error(`WebSocket error: ${e.message || "unknown"}`)), { once: true });
    });
    this.ws.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      if (message.id) {
        const p = this.pending.get(message.id);
        if (!p) return;
        this.pending.delete(message.id);
        if (message.error) p.reject(new Error(`${message.error.message}: ${p.method}`));
        else p.resolve(message.result || {});
      } else if (message.method) {
        this.events.push(message);
        for (const waiter of [...this.waiters]) {
          if (waiter.method === message.method && (!waiter.predicate || waiter.predicate(message.params || {}))) {
            clearTimeout(waiter.timer);
            this.waiters.splice(this.waiters.indexOf(waiter), 1);
            waiter.resolve(message.params || {});
          }
        }
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  waitEvent(method, timeout = 8000, predicate = null) {
    return new Promise((resolve, reject) => {
      const waiter = { method, predicate, resolve, timer: null };
      waiter.timer = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== waiter);
        reject(new Error(`Timed out waiting for ${method}`));
      }, timeout);
      this.waiters.push(waiter);
    });
  }
  close() {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.close();
  }
}

function startLabServer(mode, port) {
  const dbPath = path.join(RUNTIME, `${mode}.sqlite3`);
  const logPath = path.join(RUNTIME, `${mode}_server.log`);
  const logFd = fs.openSync(logPath, "w");
  const child = spawn(
    PYTHON,
    ["-X", "utf8", "-m", "booksafe_lab.app", "--mode", mode, "--port", String(port), "--db", dbPath, "--reset"],
    { cwd: SOURCE_ROOT, stdio: ["ignore", logFd, logFd], windowsHide: true },
  );
  child.on("exit", (code) => {
    if (code && code !== 0) console.error(`[server ${mode}] exited with ${code}`);
  });
  return { child, logFd, logPath, dbPath };
}

async function main() {
  const servers = [];
  let chrome;
  let cdp;
  let profileDir;
  const evidence = {
    browser: null,
    viewport: { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1 },
    inputs: { sqli_username: SQLI, xss_title: XSS },
    checks: {},
    screenshots: [],
    started_at: new Date().toISOString(),
  };
  try {
    console.log("[capture] starting two loopback-only servers");
    for (const [mode, port] of [["vuln", VULN_PORT], ["safe", SAFE_PORT]]) {
      const server = startLabServer(mode, port);
      servers.push(server);
      const health = await waitForHttp(`http://127.0.0.1:${port}/healthz`);
      if (health.mode !== mode) throw new Error(`unexpected health for ${mode}`);
    }
    const VULN = `http://127.0.0.1:${VULN_PORT}`;
    const SAFE = `http://127.0.0.1:${SAFE_PORT}`;

    profileDir = path.join(RUNTIME, `chrome-profile-${Date.now()}`);
    fs.mkdirSync(profileDir, { recursive: true });
    chrome = spawn(
      chromePath,
      [
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-background-networking",
        "--remote-debugging-port=0",
        `--user-data-dir=${profileDir}`,
        `--window-size=${WIDTH},${HEIGHT}`,
        "about:blank",
      ],
      { stdio: "ignore", windowsHide: true },
    );
    const activePortFile = path.join(profileDir, "DevToolsActivePort");
    for (let i = 0; i < 100 && !fs.existsSync(activePortFile); i++) await sleep(100);
    if (!fs.existsSync(activePortFile)) throw new Error("Chrome DevTools port did not appear");
    const [debugPort] = fs.readFileSync(activePortFile, "utf8").trim().split(/\r?\n/);
    const targetResponse = await fetch(`http://127.0.0.1:${debugPort}/json/new?about:blank`, { method: "PUT" });
    const target = await targetResponse.json();
    cdp = new CDP(target.webSocketDebuggerUrl);
    await cdp.open();
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: false });
    const version = await cdp.send("Browser.getVersion");
    evidence.browser = { product: version.product, revision: version.revision, userAgent: version.userAgent };

    async function evaluate(expression) {
      const result = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      if (result.exceptionDetails) throw new Error(`evaluate failed: ${JSON.stringify(result.exceptionDetails)}`);
      return result.result.value;
    }
    async function navigate(url) {
      const loaded = cdp.waitEvent("Page.loadEventFired");
      const response = await cdp.send("Page.navigate", { url });
      if (response.errorText) throw new Error(`navigate ${url}: ${response.errorText}`);
      await loaded;
      await sleep(220);
    }
    async function submit(selector) {
      const loaded = cdp.waitEvent("Page.loadEventFired");
      await evaluate(`document.querySelector(${JSON.stringify(selector)}).requestSubmit()`);
      await loaded;
      await sleep(260);
    }
    async function screenshot(name) {
      const result = await cdp.send("Page.captureScreenshot", { format: "png", fromSurface: true, captureBeyondViewport: false });
      const file = path.join(SCREENSHOT_DIR, name);
      fs.writeFileSync(file, Buffer.from(result.data, "base64"));
      const { width, height } = await evaluate("({width:window.innerWidth,height:window.innerHeight})");
      evidence.screenshots.push({ file: name, width, height, url: await evaluate("location.href") });
      console.log(`[capture] saved ${name}`);
    }
    async function fillLogin(username, password) {
      await evaluate(`(() => {
        const u = document.querySelector('#username');
        const p = document.querySelector('#password');
        u.value = ${JSON.stringify(username)};
        p.value = ${JSON.stringify(password)};
        u.focus();
      })()`);
    }
    async function clearCookies() {
      await cdp.send("Network.clearBrowserCookies");
    }

    console.log("[capture] SQL injection: vulnerable baseline");
    await navigate(`${VULN}/login`);
    await fillLogin(SQLI, "");
    await screenshot("vuln_01_sqli_payload_filled.png");
    await submit("form.form");
    const vulnSqli = {
      final_url: await evaluate("location.href"),
      pathname: await evaluate("location.pathname"),
      session_username: await evaluate("document.querySelector('[data-testid=\"session-username\"]')?.textContent?.trim() || ''"),
      session_role: await evaluate("document.querySelector('[data-testid=\"session-role\"]')?.textContent?.trim() || ''"),
      access_granted_text: await evaluate("document.querySelector('.notice-success b')?.textContent?.trim() || ''"),
    };
    evidence.checks.vuln_sqli = vulnSqli;
    if (vulnSqli.pathname !== "/admin" || vulnSqli.session_username !== "admin") throw new Error("vulnerable SQLi reproduction failed");
    await screenshot("vuln_02_admin_after_sqli.png");

    console.log("[capture] SQL injection: hardened profile");
    await clearCookies();
    await navigate(`${SAFE}/login`);
    await fillLogin(SQLI, "");
    await submit("form.form");
    const safeSqli = {
      final_url: await evaluate("location.href"),
      pathname: await evaluate("location.pathname"),
      error_text: await evaluate("document.querySelector('.alert-error')?.innerText?.trim() || ''"),
      session_cookie_visible_to_js: await evaluate("document.cookie"),
      admin_console_present: await evaluate("document.body.innerText.includes('管理员控制台')"),
    };
    evidence.checks.safe_sqli = safeSqli;
    if (safeSqli.pathname !== "/login" || !safeSqli.error_text.includes("用户名或密码错误") || safeSqli.admin_console_present) throw new Error("hardened SQLi rejection failed");
    await screenshot("safe_01_sqli_rejected.png");

    console.log("[capture] stored XSS: vulnerable baseline");
    await clearCookies();
    await navigate(`${VULN}/login`);
    await fillLogin("lin", "Book@2026");
    await submit("form.form");
    if ((await evaluate("location.pathname")) !== "/books") throw new Error("vulnerable ordinary login failed");
    await navigate(`${VULN}/new`);
    await evaluate(`(() => {
      document.querySelector('#title').value = ${JSON.stringify(XSS)};
      document.querySelector('#author').value = '安全实验小组';
      document.querySelector('#price').value = '12.50';
      document.querySelector('#description').value = '存储型 XSS 课堂对照样例，非真实交易。';
    })()`);
    await screenshot("vuln_03_new_book_payload_filled.png");
    await submit("form.form");
    await navigate(`${VULN}/books`);
    const vulnXss = {
      pathname: await evaluate("location.pathname"),
      proof_display: await evaluate("getComputedStyle(document.getElementById('proof')).display"),
      proof_text: await evaluate("document.getElementById('proof').textContent"),
      injected_script_nodes: await evaluate("document.querySelectorAll('.book-title script').length"),
      first_book_title_html: await evaluate("document.querySelector('.book-title')?.innerHTML || ''"),
    };
    evidence.checks.vuln_xss = vulnXss;
    if (vulnXss.proof_display === "none" || !vulnXss.proof_text.includes("XSS 已执行") || vulnXss.injected_script_nodes < 1) throw new Error("vulnerable XSS execution not observed");
    await screenshot("vuln_04_stored_xss_executed.png");

    console.log("[capture] stored XSS: hardened profile");
    await clearCookies();
    await navigate(`${SAFE}/login`);
    await fillLogin("lin", "Book@2026");
    await submit("form.form");
    if ((await evaluate("location.pathname")) !== "/books") throw new Error("hardened ordinary login failed");
    await navigate(`${SAFE}/new`);
    await evaluate(`(() => {
      document.querySelector('#title').value = ${JSON.stringify(XSS)};
      document.querySelector('#author').value = '安全实验小组';
      document.querySelector('#price').value = '12.50';
      document.querySelector('#description').value = '存储型 XSS 课堂对照样例，非真实交易。';
    })()`);
    await submit("form.form");
    await navigate(`${SAFE}/books`);
    const safeXss = {
      pathname: await evaluate("location.pathname"),
      proof_display: await evaluate("getComputedStyle(document.getElementById('proof')).display"),
      proof_text: await evaluate("document.getElementById('proof').textContent"),
      injected_script_nodes: await evaluate("document.querySelectorAll('.book-title script').length"),
      first_book_title_text: await evaluate("document.querySelector('.book-title')?.textContent || ''"),
      first_book_title_html: await evaluate("document.querySelector('.book-title')?.innerHTML || ''"),
    };
    evidence.checks.safe_xss = safeXss;
    if (safeXss.proof_display !== "none" || safeXss.proof_text || safeXss.injected_script_nodes !== 0 || safeXss.first_book_title_text !== XSS || safeXss.first_book_title_html.includes("<script>")) {
      throw new Error("hardened XSS output encoding did not hold");
    }
    await screenshot("safe_02_stored_xss_escaped.png");

    evidence.finished_at = new Date().toISOString();
    evidence.verdict = "全部浏览器侧断言通过：漏洞基线复现成功，加固版本阻断成功。";
    fs.writeFileSync(path.join(DATA_DIR, "browser_evidence.json"), JSON.stringify(evidence, null, 2) + "\n", "utf8");
    console.log("[capture] evidence written to browser_evidence.json");
  } finally {
    try { cdp?.close(); } catch {}
    await stopChild(chrome);
    for (const s of servers) {
      await stopChild(s.child);
      try { fs.closeSync(s.logFd); } catch {}
    }
    if (profileDir) {
      for (let attempt = 0; attempt < 8; attempt++) {
        try {
          if (fs.existsSync(profileDir)) {
            fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 150 });
          }
          break;
        } catch {
          await sleep(250);
        }
      }
    }
  }
}

main().catch((error) => {
  console.error("[capture] FAILED", error.stack || error);
  process.exitCode = 1;
});
