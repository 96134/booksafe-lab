# BookSafe Lab

BookSafe Lab 用虚构的校园二手书市场演示 Web 应用如何核验登录身份、控制管理页访问和展示用户提交的书名。两组配置采用相同的业务流程，便于比较参数绑定、HTML 输出编码和会话保护的作用。

> **仅限本地隔离教学。** 项目包含刻意保留缺陷的对照实现，服务仅绑定 `127.0.0.1`。请使用虚构数据，不要将服务暴露到公网或校园网。示例账户和口令只用于演示。

## 论文与源码对照

| 论文位置 | 核对内容 | 源码 |
| --- | --- | --- |
| 图 1 | 初始化虚构账户和书目，限定本机访问 | [db.py](booksafe_lab/db.py#L42-L95)、[app.py](booksafe_lab/app.py#L324-L331) |
| 图 2 至图 5 | 身份认证、会话创建与管理页的角色检查 | [认证查询](booksafe_lab/app.py#L82-L106)、[登录处理](booksafe_lab/app.py#L276-L287)、[角色检查](booksafe_lab/app.py#L228-L239) |
| 图 6 | 书目字段校验与参数化写入 | [发布处理](booksafe_lab/app.py#L289-L321) |
| 图 7、图 8 | HTML 文本编码与标题渲染 | [编码函数](booksafe_lab/views.py#L21-L23)、[书目模板](booksafe_lab/views.py#L141-L161) |
| 表 1 | HTTP 响应、浏览器观测和回归检查 | [HTTP 记录](scripts/run_experiments.py)、[浏览器记录](scripts/capture_evidence.mjs)、[测试用例](tests/test_security.py) |
| 附录 B.2 | 5 个普通书名的文本保真检查 | [独立检查程序](supplement/title_check.py) |

## 在本机查看加固版

应用使用 Python 标准库和 SQLite。课程实验采用 Python 3.12。在仓库根目录执行以下命令，显式选择加固配置。

```sh
python -m booksafe_lab.app --mode safe --port 8766 --db runtime/booksafe_safe.sqlite3
```

浏览器打开 <http://127.0.0.1:8766/>，结束后按 Ctrl+C 停止服务。运行时文件保存在 `runtime/` 目录。该教学项目的口令存储方式不适合生产环境。

## 如何理解实验记录

原工程的 24 项测试包括 14 项加固版检查、8 项基线行为检查和 2 项启动限制检查。基线测试通过表示观察到了预设现象。判断防护是否有效，还需对照正常登录、普通成员访问权限、发布结果与浏览器解析出的标题。

附录 B.2 的独立检查使用内存数据库，无需启动 Web 服务。

```sh
python supplement/title_check.py
```

记录脚本沿用课程材料的目录布局，输出目录为仓库上一级的 `03_实验结果/`。浏览器采集需要 Node.js 22 或更高版本以及 Chrome 或 Edge。实验输出可能包含临时会话信息，应保留在本地。

