"""연습용 접속 기록(lab/captures/sample-access.log)을 만든다. 주소는 문서용으로 정해진 가짜다.

실행: python tools/make_sample_log.py
"""

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).parent.parent / "lab" / "captures" / "sample-access.log"
PAGES = ["/", "/shop", "/shop?id=3", "/login", "/static/app.js", "/about", "/shop?q=%EC%82%AC%EA%B3%BC"]
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"


def main():
    dice = random.Random(1)
    now = datetime(2026, 12, 24, 9, 0, tzinfo=timezone(timedelta(hours=9)))
    lines = []

    def add(client, request, status, after=1, agent=BROWSER):
        nonlocal now
        now += timedelta(seconds=after)
        lines.append(f'{client} - - [{now:%d/%b/%Y:%H:%M:%S %z}] "{request}" {status} {dice.randint(200, 9000)} "-" "{agent}"')

    for i in range(400):
        add(f"203.0.113.{dice.randint(1, 40)}", f"GET {dice.choice(PAGES)} HTTP/1.1",
            dice.choice([200, 200, 200, 304]), dice.randint(20, 200))
        if i == 100:  # 숨은 파일과 페이지를 자동으로 찾는 도구
            for path in ("/.env", "/.git/config", "/wp-config.php.bak", "/backup.zip"):
                add("198.51.100.7", f"GET {path} HTTP/1.1", 200 if path == "/.git/config" else 404, agent="gobuster/3.6")
            for n in range(25):
                add("198.51.100.7", f"GET /admin{n} HTTP/1.1", 404, agent="gobuster/3.6")
        if i == 200:  # 비밀번호를 차례로 넣어 보다가 맞힘
            for n in range(14):
                add("192.0.2.50", "POST /login HTTP/1.1", 302 if n == 13 else 200, 2)
        if i == 300:
            add("192.0.2.99", "GET /shop?id=3%27%20OR%201=1--%20 HTTP/1.1", 500, agent="sqlmap/1.8")
            add("192.0.2.99", "GET /download?file=../../etc/passwd HTTP/1.1", 200)
            add("192.0.2.99", r"\x16\x03\x01\x02", 400, agent="-")
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
