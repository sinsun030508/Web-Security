"""웹 서버의 접속 기록 읽기: Apache·nginx, 파이썬 개발 서버(이 실습 사이트), Windows IIS.

접속 기록에는 요청한 주소와 응답 코드만 있고 본문은 없다. 그래서 POST로 보낸 공격은 보이지 않고,
공격이 통했는지도 응답 코드로 짐작할 수 있을 뿐이다.
"""

import ipaddress
import re
import urllib.parse
from collections import Counter
from datetime import datetime, timedelta, timezone

from lab.pcap_reader import CaptureError

MAX_LINES = 200_000
SERVER = "내 서버"  # 기록에 사이트 이름이 없을 때
TEXT = r'"((?:[^"\\]|\\.)*)"'
LINE = re.compile(rf'(?:(\S+) )?(\S+) \S+ \S+ \[([^\]]{{10,40}})\] {TEXT} (\d{{3}}) (?:\d+|-)'
                  rf'(?: {TEXT} {TEXT})?')
# 파이썬 개발 서버는 주소를 풀어서 적으므로 따옴표와 빈칸이 그대로 들어 있을 수 있다.
PYTHON_LINE = re.compile(r'(?:INFO:werkzeug:)?(\S+) - - \[(\d\d/\w{3}/\d{4} \d\d:\d\d:\d\d)\] "(.*)" (\d{3}) (?:\d+|-)')
REQUEST = re.compile(r"([A-Z]{3,20}) ((?:/|https?://|\*).*?)(?: HTTP/(\d(?:\.\d)?))?", re.S)
TIME = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(\d{4})[: ](\d\d):(\d\d):(\d\d)(?: ([+-])(\d\d)(\d\d))?")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
COLOR = re.compile(r"\x1b\[[0-9;]*m")  # 터미널 화면을 그대로 저장한 기록


def looks_like_log(data: bytes) -> bool:
    if b"\0" in data[:4000]:
        return False
    lines = data[:20_000].decode("utf-8-sig", "replace").splitlines()[:50]
    lines = [COLOR.sub("", line) for line in lines]
    return any(line.startswith("#Fields: ") or PYTHON_LINE.fullmatch(line) or LINE.match(line) for line in lines)


def read_time(text) -> float:
    m = TIME.match(text)
    if not m or m.group(2) not in MONTHS:
        raise ValueError
    zone = timedelta(hours=int(m.group(8) or 0), minutes=int(m.group(9) or 0))
    zone = timezone(-zone if m.group(7) == "-" else zone)
    return datetime(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)),
                    int(m.group(4)), int(m.group(5)), int(m.group(6)), tzinfo=zone).timestamp()


def plain(text) -> str:
    """기록할 때 바꿔 적은 글자(\\x22, \\")를 되돌린다."""
    text = re.sub(r"\\x([0-9a-fA-F]{2})", r"%\1", text or "")
    return re.sub(r"\\(.)", r"\1", text)


def _common(line):
    """Apache·nginx 한 줄 → (시각, 주소, 사이트, 요청, 응답 코드, Referer, User-Agent)"""
    if m := PYTHON_LINE.fullmatch(line):
        return read_time(m.group(2)), m.group(1), "", m.group(3), int(m.group(4)), "", ""
    m = LINE.match(line)
    if not m:
        return None
    site, client, when, request, status, referer, agent = m.groups()
    return read_time(when), client, site or "", plain(request), int(status), plain(referer), plain(agent)


def _iis(names, line):
    """IIS는 줄마다 빈칸으로 나눈 값을 적고, 값 속의 빈칸은 +로 바꾼다."""
    values = line.split(" ")
    if len(values) != len(names):
        return None
    row = {n: "" if v == "-" else v for n, v in zip(names, values)}
    when = datetime.fromisoformat(f"{row['date']}T{row['time']}+00:00").timestamp()
    query = "?" + row["cs-uri-query"] if row.get("cs-uri-query") else ""
    return (when, row["c-ip"], row.get("cs-host", ""), f"{row['cs-method']} {row['cs-uri-stem']}{query}",
            int(row["sc-status"]), row.get("cs(Referer)", ""), row.get("cs(User-Agent)", "").replace("+", " "))


def read_messages(data: bytes, Message, parse_pairs) -> tuple[list, list[str], bool]:
    """(요청들, 알림, 너무 많아 뒤를 잘랐는지). 번호는 파일의 줄 번호다."""
    found, names, skipped, strange, sizes = [], None, 0, 0, data.count(b"\n")
    for no, raw in enumerate(data.decode("utf-8-sig", "replace").split("\n")[:MAX_LINES], 1):
        line = COLOR.sub("", raw[:20_000]).rstrip()
        if line.startswith("#Fields: "):
            names = line[9:].split(" ")
        if not line or line[0] == "#":
            continue
        try:
            row = _iis(names, line) if names else _common(line)
        except (ValueError, KeyError, OverflowError):
            row = None
        if row is None:
            skipped += 1
            continue
        ts, client, site, request, status, referer, agent = row
        asked = REQUEST.fullmatch(request)
        if not asked:
            strange += 1  # HTTPS를 HTTP 포트로 보냈거나 포트 스캔 도구가 보낸 글자
            continue
        method, target, version = asked.groups()
        path, _, query_text = re.sub(r"^https?://[^/?]*", "", target).partition("?")
        query = parse_pairs(query_text)
        headers = [(n, v) for n, v in (("referer", referer), ("user-agent", agent)) if v and v != "-"]
        found.append(Message(
            no, ts, client[:100], f"{site or SERVER}:0", method, (site or SERVER)[:200], urllib.parse.unquote(path),
            query, headers, query, status=status, response_no=no, encrypted=True, http2=version == "2.0"))
    if not found:
        raise CaptureError("읽을 수 있는 접속 기록이 없습니다. Apache, nginx, IIS의 기본 형식을 지원합니다.")
    return found, notes(found, skipped, strange), sizes > MAX_LINES


def notes(messages, skipped, strange) -> list[str]:
    found = ["접속 기록에는 요청 본문과 응답 내용이 없습니다. POST로 보낸 공격은 보이지 않고, "
             "공격이 통했는지는 응답 코드로 짐작만 할 수 있습니다."]
    clients = {m.client for m in messages}
    if len(messages) >= 50 and len(clients) == 1 and _inside(next(iter(clients))):
        found.append("모든 요청이 안쪽 주소 하나에서 왔습니다. 앞에 프록시가 있다면, 실제 방문자의 주소를 적도록 "
                     "웹 서버를 설정해야 공격자를 구분할 수 있습니다.")
    if strange:
        found.append(f"HTTP 요청이 아닌 글자가 온 줄 {strange}개는 세지 않았습니다. 포트를 훑는 도구가 흔히 남깁니다.")
    if skipped:
        found.append(f"형식을 알 수 없는 줄 {skipped}개는 건너뛰었습니다.")
    return found


def _inside(client):
    try:
        return ipaddress.ip_address(client).is_private
    except ValueError:
        return False


def talkers(messages) -> list[tuple[str, str, int]]:
    seen = Counter((m.client, m.host) for m in messages)
    return [(client, host, count) for (client, host), count in seen.most_common(20)]


def statuses(messages) -> list[tuple[str, int]]:
    names = {2: "정상(2xx)", 3: "이동(3xx)", 4: "요청 문제(4xx)", 5: "서버 오류(5xx)"}
    return Counter(names.get(m.status // 100, "그 밖") for m in messages).most_common()
