"""접속 기록 한 줄 읽기: Apache·nginx, 파이썬 개발 서버(이 실습 사이트), Windows IIS."""

import re
import urllib.parse
from datetime import datetime, timedelta, timezone

MAX_LINE = 20_000
TEXT = r'"((?:[^"\\]|\\.)*)"'
LINE = re.compile(rf'(?:\S+ )?(\S+) \S+ [^\[]{{1,200}}? \[([^\]]{{10,40}})\] {TEXT} (\d{{3}}) \S+(?: {TEXT} {TEXT})?')
# 파이썬 개발 서버는 주소를 풀어서 적으므로 따옴표와 빈칸이 그대로 들어 있을 수 있다.
PYTHON_LINE = re.compile(r'(?:INFO:werkzeug:)?(\S+) - - \[(\d\d/\w{3}/\d{4} \d\d:\d\d:\d\d)\] "(.*)" (\d{3}) (?:\d+|-)')
REQUEST = re.compile(r"([A-Z]{3,20}) ((?:/|https?://|\*).*?)(?: HTTP/\d(?:\.\d)?)?", re.S)
TIME = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(\d{4})[: ](\d\d):(\d\d):(\d\d)(?: ([+-])(\d\d)(\d\d))?")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
COLOR = re.compile(r"\x1b\[[0-9;]*m")  # 터미널 화면을 그대로 저장한 기록


def looks_like_log(data: bytes) -> bool:
    if b"\0" in data[:4000]:
        return False
    lines = [COLOR.sub("", line) for line in data[:20_000].decode("utf-8-sig", "replace").splitlines()[:50]]
    return any(line.startswith("#Fields: ") or PYTHON_LINE.fullmatch(line) or LINE.match(line) for line in lines)


def read_time(text) -> tuple[float, timezone]:
    """(초, 시간대). 시간대가 없으면 UTC로 본다."""
    m = TIME.match(text)
    if not m or m.group(2) not in MONTHS:
        raise ValueError
    ahead = timedelta(hours=int(m.group(8) or 0), minutes=int(m.group(9) or 0))
    zone = timezone(-ahead if m.group(7) == "-" else ahead)
    return datetime(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)),
                    int(m.group(4)), int(m.group(5)), int(m.group(6)), tzinfo=zone).timestamp(), zone


def plain(text) -> str:
    """기록할 때 바꿔 적은 글자(\\x22, \\")를 되돌린다."""
    if not text or "\\" not in text:
        return text or ""
    return re.sub(r"\\(.)", r"\1", re.sub(r"\\x([0-9a-fA-F]{2})", r"%\1", text))


class Reader:
    """줄을 차례로 읽는다. IIS 기록은 앞에 나온 #Fields 줄이 다음 줄들의 순서를 정한다."""

    def __init__(self):
        self.fields = None

    def read(self, raw):
        """(시각, 시간대, 주소, 메서드, 요청 주소, 응답 코드, User-Agent, Referer). 건너뛸 줄은 None, 못 읽는 줄은 ValueError."""
        line = COLOR.sub("", raw[:MAX_LINE]).rstrip()
        if line.startswith("#Fields: "):
            self.fields = line[9:].split(" ")
        if not line or line[0] == "#":
            return None
        try:
            when, zone, client, request, status, agent, referer = self._iis(line) if self.fields else self._common(line)
        except (KeyError, OverflowError, OSError) as exc:
            raise ValueError from exc
        asked = REQUEST.fullmatch(request)
        if not asked:
            raise ValueError
        target = re.sub(r"^https?://[^/?]*", "", asked.group(2)) or "/"
        return when, zone, client, asked.group(1), target, status, "" if agent == "-" else agent, "" if referer == "-" else referer

    @staticmethod
    def _common(line):
        if m := PYTHON_LINE.fullmatch(line):
            return *read_time(m.group(2)), m.group(1), m.group(3), int(m.group(4)), "", ""
        m = LINE.match(line)
        if not m:
            raise ValueError
        client, when, request, status, referer, agent = m.groups()
        return *read_time(when), client, plain(request), int(status), plain(agent), plain(referer)

    def _iis(self, line):
        """IIS는 줄마다 빈칸으로 나눈 값을 적고, 값 속의 빈칸은 +로 바꾼다. 시각은 UTC다."""
        values = line.split(" ")
        if len(values) != len(self.fields):
            raise ValueError
        row = {n: "" if v == "-" else v for n, v in zip(self.fields, values)}
        when = datetime.fromisoformat(f"{row['date']}T{row['time']}+00:00").timestamp()
        query = "?" + row["cs-uri-query"] if row.get("cs-uri-query") else ""
        return (when, timezone.utc, row["c-ip"], f"{row['cs-method']} {row['cs-uri-stem']}{query}", int(row["sc-status"]),
                row.get("cs(User-Agent)", "").replace("+", " "), row.get("cs(Referer)", ""))
