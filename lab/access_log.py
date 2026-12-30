"""접속 기록 한 줄 읽기: Apache·nginx, 파이썬 개발 서버(이 실습 사이트), Windows IIS, AWS(S3, CloudFront, 로드 밸런서)."""

import re
import urllib.parse
from datetime import datetime, timedelta, timezone

MAX_LINE = 20_000
TEXT = r'"((?:[^"\\]|\\.)*)"'
LINE = re.compile(rf'(?:\S+ )?(\S+) \S+ [^\[]{{1,200}}? \[([^\]]{{10,40}})\] {TEXT} (\d{{3}}) \S+(?: {TEXT} {TEXT})?')
# 파이썬 개발 서버는 주소를 풀어서 적으므로 따옴표와 빈칸이 그대로 들어 있을 수 있다.
PYTHON_LINE = re.compile(r'(?:INFO:werkzeug:)?(\S+) - - \[(\d\d/\w{3}/\d{4} \d\d:\d\d:\d\d)\] "(.*)" (\d{3}) (?:\d+|-)')
# 저장소(S3): 주인 버킷 [시각] 주소 요청한 계정 요청 번호 동작 파일 "요청" 응답 코드 …
S3_LINE = re.compile(rf'\S+ \S+ \[([^\]]{{10,40}})\] (\S+) (\S+) \S+ ([A-Z0-9]+\.[A-Z0-9_.]+) \S+ (?:{TEXT}|-) (\d{{3}}|-)(?: \S+){{5}}(?: (?:{TEXT}|-) (?:{TEXT}|-))?')
# 로드 밸런서(ALB): 종류 시각 이름 주소:포트 서버 걸린 시간 셋 응답 코드 …
ALB_LINE = re.compile(rf'(?:https?|h2|grpcs?|wss?) (\d{{4}}-\d\d-\d\dT[\d:]{{8}})(?:\.\d+)?Z \S+ \[?([0-9a-fA-F.:]+?)\]?:\d+ \S+ \S+ \S+ \S+ (\d{{3}}|-) \S+ \S+ \S+ {TEXT} {TEXT}')
REQUEST = re.compile(r"([A-Z]{3,20}) ((?:/|https?://|\*).*?)(?: HTTP/\d(?:\.\d)?)?", re.S)
TIME = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(\d{4})[: ](\d\d):(\d\d):(\d\d)(?: ([+-])(\d\d)(\d\d))?")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
COLOR = re.compile(r"\x1b\[[0-9;]*m")  # 터미널 화면을 그대로 저장한 기록


def is_row(line) -> bool:
    return bool(line.startswith("#Fields: ") or PYTHON_LINE.fullmatch(line) or LINE.match(line) or S3_LINE.match(line) or ALB_LINE.match(line))


def looks_like_log(data: bytes) -> bool:
    if b"\0" in data[:4000]:
        return False
    lines = [COLOR.sub("", line) for line in data[:20_000].decode("utf-8-sig", "replace").splitlines()[:50]]
    return any(map(is_row, lines))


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
    """줄을 차례로 읽는다. IIS와 CloudFront 기록은 앞에 나온 #Fields 줄이 다음 줄들의 순서를 정한다."""

    def __init__(self):
        self.fields = None
        self.who = self.action = ""  # S3 기록에만 있는 것: 요청한 계정("-"는 로그인하지 않음)과 동작

    def read(self, raw):
        """(시각, 시간대, 주소, 메서드, 요청 주소, 응답 코드, User-Agent, Referer). 건너뛸 줄은 None, 못 읽는 줄은 ValueError."""
        line = COLOR.sub("", raw[:MAX_LINE]).rstrip()
        if line.startswith("#Fields: "):
            self.fields = line[9:].split(" ")
        self.who = self.action = ""
        if not line or line[0] == "#":
            return None
        stored = S3_LINE.match(line)
        if stored and (stored.group(5) or "-") == "-":
            return None  # 보관 기간이 지나 저절로 지운 것처럼 요청 없이 생긴 줄
        try:
            when, zone, client, request, status, agent, referer = self._iis(line) if self.fields else self._common(line)
        except (KeyError, OverflowError, OSError) as exc:
            raise ValueError from exc
        asked = REQUEST.fullmatch(request)
        if not asked:
            raise ValueError
        target = re.sub(r"^https?://[^/?]*", "", asked.group(2)) or "/"
        return when, zone, client, asked.group(1), target, status, "" if agent == "-" else agent, "" if referer == "-" else referer

    def _common(self, line):
        if m := S3_LINE.match(line):
            when, client, self.who, self.action, request, status, referer, agent = m.groups()
            return *read_time(when), client, plain(request), 0 if status == "-" else int(status), plain(agent), plain(referer)
        if m := ALB_LINE.match(line):
            when, client, status, request, agent = m.groups()
            return datetime.fromisoformat(when + "+00:00").timestamp(), timezone.utc, client, request, 0 if status == "-" else int(status), agent, ""
        if m := PYTHON_LINE.fullmatch(line):
            return *read_time(m.group(2)), m.group(1), m.group(3), int(m.group(4)), "", ""
        m = LINE.match(line)
        if not m:
            raise ValueError
        client, when, request, status, referer, agent = m.groups()
        return *read_time(when), client, plain(request), int(status), plain(agent), plain(referer)

    def _iis(self, line):
        """IIS는 줄마다 빈칸으로 나눈 값을 적고, 값 속의 빈칸은 +로 바꾼다. CloudFront는 탭으로 나눈다. 시각은 UTC다."""
        tabs = "\t" in line
        values = line.split("\t" if tabs else " ")
        if len(values) != len(self.fields):
            raise ValueError
        row = {n: "" if v == "-" else v for n, v in zip(self.fields, values)}
        when = datetime.fromisoformat(f"{row['date']}T{row['time']}+00:00").timestamp()
        query = "?" + row["cs-uri-query"] if row.get("cs-uri-query") else ""
        agent = row.get("cs(User-Agent)", "")
        return (when, timezone.utc, row["c-ip"], f"{row['cs-method']} {row['cs-uri-stem']}{query}", int(row["sc-status"]),
                urllib.parse.unquote(agent) if tabs else agent.replace("+", " "), row.get("cs(Referer)", ""))
