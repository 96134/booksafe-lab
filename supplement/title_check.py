"""普通书名的文本保真检查。只使用内存数据库和本地 HTML 解析器。"""
import html
import json
import platform
import sqlite3
from html.parser import HTMLParser

TITLES = ("O'Reilly", "A&B", "a < b", "《C++》", 'A"B')


class TitleParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)

    def handle_data(self, value):
        self.text.append(value)


def check():
    results = []
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE books (title TEXT)")
        for title in TITLES:
            conn.execute("INSERT INTO books VALUES (?)", (title,))
            stored = conn.execute("SELECT title FROM books WHERE title = ?", (title,)).fetchone()[0]
            encoded = html.escape(stored, quote=True)
            parser = TitleParser()
            parser.feed("<h3>" + encoded + "</h3>")
            parser.close()
            recovered = "".join(parser.text)
            results.append(dict(输入=title, 读回值=stored, 编码结果=encoded,
                                元素=parser.tags, 文本=recovered,
                                通过=title == stored == recovered and parser.tags == ["h3"]))
    finally:
        conn.close()
    return dict(Python=platform.python_version(), SQLite=sqlite3.sqlite_version,
                样本数=len(results), 通过数=sum(i["通过"] for i in results), 记录=results)


if __name__ == "__main__":
    print(json.dumps(check(), ensure_ascii=False, indent=2))

