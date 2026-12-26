"""HTML rendering for the local BookSafe Lab.

Only the two fields used for the stored-XSS comparison are deliberately
different between profiles: ``vuln`` inserts stored text as raw HTML, while
``safe`` applies context-aware HTML escaping at every output sink.
"""

from __future__ import annotations

import html
from typing import Any, Mapping, Sequence


APP_NAME = "BookSafe Lab"
MODE_TEXT = {
    "vuln": ("实验模式 A", "漏洞基线", "vuln"),
    "safe": ("实验模式 B", "加固版本", "safe"),
}


def esc(value: Any) -> str:
    """Escape data for HTML text and quoted-attribute contexts."""
    return html.escape(str(value), quote=True)


def layout(state: Any, user: Mapping[str, Any] | None, title: str, body: str) -> str:
    phase, label, css_mode = MODE_TEXT[state.mode]
    role = "管理员" if user and user["role"] == "admin" else "普通用户"
    if user:
        nav = (
            f'<span class="nav-user"><span class="avatar">{esc(user["display_name"][0])}</span>'
            f'<span><b>{esc(user["display_name"])}</b><small>{esc(user["username"])} · {role}</small></span></span>'
            '<form method="post" action="/logout" class="inline-form">'
            '<button type="submit" class="nav-link nav-button">退出</button></form>'
        )
    else:
        nav = '<a class="nav-link" href="/books">书市</a><a class="nav-cta" href="/login">登录实验台</a>'
    proof = '<div id="proof" class="proof" role="status"></div>'
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)} · {APP_NAME}</title>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body class="mode-{css_mode}">
  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="/books" aria-label="BookSafe Lab 首页">
        <span class="brand-mark" aria-hidden="true"><span></span></span>
        <span class="brand-text"><b>BookSafe <em>LAB</em></b><small>校园二手书安全实验台</small></span>
      </a>
      <nav class="nav" aria-label="主导航">{nav}</nav>
    </div>
  </header>
  <div class="mode-strip">
    <div class="mode-strip-inner">
      <div class="mode-name"><i></i>{phase} · {label}</div>
      <div class="scope-note">仅限 127.0.0.1 本地教学实验 <span>·</span> 不对真实系统开展测试</div>
    </div>
  </div>
  {proof}
  <main class="page">{body}</main>
  <footer class="footer"><span>BookSafe Lab 1.0</span><span>刻意脆弱的离线教学靶场 · 所有数据均为虚构演示数据</span></footer>
</body>
</html>"""


def login_page(state: Any, user: Mapping[str, Any] | None, username: str = "", error: str = "") -> str:
    phase, label, _ = MODE_TEXT[state.mode]
    error_box = f'<div class="alert alert-error" role="alert"><strong>登录失败</strong><span>{esc(error)}</span></div>' if error else ""
    body = f"""
<section class="auth-grid">
  <aside class="auth-aside">
    <div class="aside-kicker"><span></span> IDENTITY GATEWAY</div>
    <h1>每一次登录，<br>都应先经过<br><em>可靠的身份校验。</em></h1>
    <p class="aside-lead">BookSafe Lab 把 SQL 注入与存储型 XSS 放进同一个校园二手书场景，在隔离环境里观察漏洞如何产生，又如何被分层措施阻断。</p>
    <div class="aside-rule"></div>
    <div class="phase-chip"><b>{phase}</b><span>{label}</span></div>
    <p class="aside-foot">普通用户演示账号：<code>lin</code> / <code>Book@2026</code></p>
  </aside>
  <section class="auth-panel">
    <div class="panel-heading">
      <span class="eyebrow">SIGN IN</span>
      <h2>登录实验台</h2>
      <p>使用演示账号进入二手书市集，或输入课堂约定的测试载荷。</p>
    </div>
    {error_box}
    <form method="post" action="/login" class="form" autocomplete="off">
      <label for="username">用户名</label>
      <input id="username" name="username" type="text" value="{esc(username)}" placeholder="请输入用户名" maxlength="200" required autofocus>
      <label for="password">密码</label>
      <input id="password" name="password" type="password" placeholder="请输入密码" maxlength="200" autocomplete="new-password">
      <button type="submit" class="btn btn-primary btn-wide">进入实验台 <span>→</span></button>
    </form>
    <p class="form-tip"><b>观察提示</b>　对比两种模式下，同一条输入经过身份校验后的不同结果。</p>
  </section>
</section>"""
    return layout(state, user, "登录实验台", body)


def admin_page(state: Any, user: Mapping[str, Any], counts: Mapping[str, int]) -> str:
    rows = state_recent_users(state)
    table_rows = "".join(
        f'<tr><td>{esc(row["username"])}</td><td>{esc(row["display_name"])}</td>'
        f'<td><span class="badge {"badge-admin" if row["role"] == "admin" else "badge-member"}">'
        f'{"管理员" if row["role"] == "admin" else "普通用户"}</span></td></tr>'
        for row in rows
    )
    body = f"""
<section class="admin-hero">
  <div>
    <span class="eyebrow light">ADMIN CONSOLE · ROLE CHECK PASSED</span>
    <h1>管理员控制台</h1>
    <p>当前请求已通过角色校验，系统识别到的会话身份为 <code>{esc(user["username"])}</code>。</p>
  </div>
  <div class="hero-emblem" aria-hidden="true"><span>✓</span></div>
</section>
<div class="notice notice-success"><span class="notice-icon">✓</span><div><b>已获得管理员权限</b><p>页面顶部身份标识与下方受保护内容使用同一服务器端会话。</p></div></div>
<section class="stat-grid">
  <div class="stat-card"><span>当前会话用户</span><b data-testid="session-username">{esc(user["username"])}</b><small>{esc(user["display_name"])}</small></div>
  <div class="stat-card accent"><span>会话角色</span><b data-testid="session-role">admin · 管理员</b><small>可访问受保护管理页面</small></div>
  <div class="stat-card"><span>实验数据</span><b>{counts["users"]} <i>账户</i> / {counts["books"]} <i>书目</i></b><small>数据仅位于本机 SQLite 文件</small></div>
</section>
<section class="content-card">
  <div class="section-head"><div><span class="eyebrow">PROTECTED VIEW</span><h2>实验账户审计</h2></div><span class="pill">仅管理员可见</span></div>
  <table class="data-table"><thead><tr><th>用户名</th><th>显示名称</th><th>角色</th></tr></thead><tbody>{table_rows}</tbody></table>
</section>"""
    return layout(state, user, "管理员控制台", body)


def state_recent_users(state: Any) -> list[Mapping[str, Any]]:
    # Imported lazily to keep views free of server/session logic.
    with state.connect() as conn:
        return conn.execute(
            "SELECT username, display_name, role FROM users ORDER BY id"
        ).fetchall()


def _book_fields(state: Any, book: Mapping[str, Any]) -> tuple[str, str, str]:
    if state.mode == "safe":
        return esc(book["title"]), esc(book["author"]), esc(book["description"])
    # INTENTIONALLY VULNERABLE BASELINE: raw stored strings enter HTML sinks.
    return str(book["title"]), str(book["author"]), str(book["description"])


def books_page(
    state: Any,
    user: Mapping[str, Any] | None,
    books: Sequence[Mapping[str, Any]],
    notice: str = "",
) -> str:
    cards = []
    for book in books:
        title, author, description = _book_fields(state, book)
        owner = esc(book["display_name"])
        cards.append(
            f"""<article class="book-card">
  <div class="book-top"><span class="book-tag">教材 · 二手</span><span class="book-id">NO. {int(book["id"]):03d}</span></div>
  <h3 class="book-title">{title}</h3>
  <p class="book-author">作者：{author}</p>
  <p class="book-desc">{description}</p>
  <div class="book-bottom"><span class="price"><i>¥</i>{float(book["price"]):.2f}</span><span class="seller">卖家 · {owner}</span></div>
</article>"""
        )
    notice_box = ""
    if notice == "created":
        notice_box = '<div class="notice notice-info"><span class="notice-icon">＋</span><div><b>书目已发布</b><p>新记录已经写入本机 SQLite；下面观察它如何被渲染。</p></div></div>'
    primary = '<a class="btn btn-primary" href="/new">＋ 发布二手书</a>' if user else '<a class="btn btn-primary" href="/login">登录后发布</a>'
    role_hint = ""
    if user:
        role_hint = f'<a class="nav-link" href="{"/admin" if user["role"] == "admin" else "/books"}">{"进入管理员控制台" if user["role"] == "admin" else "我的书市"}</a>'
    body = f"""
<section class="market-head">
  <div><span class="eyebrow">CAMPUS SECOND-HAND BOOKS</span><h1>校园二手书市集</h1><p>让教材循环起来，也让每一次数据展示都经过安全边界。</p></div>
  <div class="market-actions"><span class="count-chip"><b>{len(books)}</b> 本在售</span>{primary}</div>
</section>
{notice_box}
<div class="market-meta"><span><i class="dot"></i> 最新发布优先</span><span>当前视图：<b>{"输出编码已启用" if state.mode == "safe" else "原始 HTML 拼接"}</b></span>{role_hint}</div>
<section class="book-grid" aria-label="在售书目">{''.join(cards)}</section>"""
    return layout(state, user, "校园二手书市集", body)


def new_book_page(state: Any, user: Mapping[str, Any], error: str = "", values: Mapping[str, Any] | None = None) -> str:
    values = values or {}
    error_box = f'<div class="alert alert-error" role="alert"><strong>发布失败</strong><span>{esc(error)}</span></div>' if error else ""
    body = f"""
<section class="form-page">
  <div class="panel-heading">
    <span class="eyebrow">NEW LISTING</span>
    <h1>发布二手书</h1>
    <p>填写书目信息。当前登录用户：<b>{esc(user["display_name"])}</b>（{esc(user["username"])}）。</p>
  </div>
  {error_box}
  <form method="post" action="/books/new" class="form form-card" autocomplete="off">
    <label for="title">书名 / 标题</label>
    <input id="title" name="title" type="text" maxlength="300" placeholder="例如：计算机网络基础（第3版）" value="{esc(values.get("title", ""))}" required>
    <div class="form-row">
      <div><label for="author">作者</label><input id="author" name="author" type="text" maxlength="100" placeholder="请输入作者" value="{esc(values.get("author", ""))}" required></div>
      <div><label for="price">售价（元）</label><input id="price" name="price" type="number" min="0.01" max="9999" step="0.01" placeholder="0.00" value="{esc(values.get("price", ""))}" required></div>
    </div>
    <label for="description">书目描述</label>
    <textarea id="description" name="description" rows="5" maxlength="800" placeholder="描述成色、笔记情况或交易方式…">{esc(values.get("description", ""))}</textarea>
    <div class="form-actions"><a class="btn btn-ghost" href="/books">返回书市</a><button type="submit" class="btn btn-primary">发布书目 <span>→</span></button></div>
  </form>
</section>"""
    return layout(state, user, "发布二手书", body)


def message_page(state: Any, user: Mapping[str, Any] | None, title: str, heading: str, message: str, action: str = "/books") -> str:
    body = f"""
<section class="message-card">
  <span class="eyebrow">NOTICE</span>
  <h1>{esc(heading)}</h1>
  <p>{esc(message)}</p>
  <a class="btn btn-primary" href="{esc(action)}">返回书市</a>
</section>"""
    return layout(state, user, title, body)
