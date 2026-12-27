"""달력 파일(.ics)을 읽는다. 줄을 잇고, 칸을 나누고, 적힌 때를 세계 표준시로 바꾼다."""

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

MAX_LINES, MAX_DEPTH = 400_000, 20
PARAM = re.compile(r';([A-Za-z0-9-]{1,80})=((?:"[^"]{0,20000}"|[^";:]{0,20000}))')
ESCAPE = re.compile(r"\\([\\;,nN])")
CARET = re.compile(r"\^([n^'])")
WHEN = re.compile(r"(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)(Z?))?\Z")
OFFSET = re.compile(r"([+-])(\d\d)(\d\d)(\d\d)?\Z")
LENGTH = re.compile(r"([+-]?)P(?:(\d{1,6})W)?(?:(\d{1,6})D)?(?:T(?:(\d{1,6})H)?(?:(\d{1,8})M)?(?:(\d{1,9})S)?)?\Z")
DAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")
# 윈도우가 쓰는 시간대 이름 가운데 자주 보이는 것
WINDOWS = {"korea standard time": "Asia/Seoul", "tokyo standard time": "Asia/Tokyo", "china standard time": "Asia/Shanghai", "singapore standard time": "Asia/Singapore", "india standard time": "Asia/Kolkata",
           "gmt standard time": "Europe/London", "w. europe standard time": "Europe/Berlin", "romance standard time": "Europe/Paris", "eastern standard time": "America/New_York",
           "central standard time": "America/Chicago", "mountain standard time": "America/Denver", "pacific standard time": "America/Los_Angeles", "utc": "UTC"}


@dataclass
class Line:
    name: str
    params: dict
    value: str
    no: int


@dataclass
class Part:
    """BEGIN과 END 사이 한 덩어리."""
    kind: str
    lines: list = field(default_factory=list)
    parts: list = field(default_factory=list)

    def all(self, name):
        return [x for x in self.lines if x.name == name]

    def get(self, name):
        return next((x for x in self.lines if x.name == name), None)

    def value(self, name):
        line = self.get(name)
        return line.value if line else ""

    def text(self, name):
        return plain(self.value(name))

    def walk(self):
        yield self
        for p in self.parts:
            yield from p.walk()


def plain(value):
    """글 칸의 `\\n`, `\\,`를 원래 글자로."""
    return ESCAPE.sub(lambda m: "\n" if m[1] in "nN" else m[1], value)


def unfold(text):
    """긴 줄은 빈칸이나 탭으로 시작하는 줄로 이어 적는다. (줄 번호, 글)"""
    joined, first = [], 0
    for no, row in enumerate(re.split(r"\r\n|\n|\r", text)[:MAX_LINES], 1):
        if row[:1] in (" ", "\t") and joined:
            joined.append(row[1:])
            continue
        if joined and joined[0]:
            yield first, "".join(joined)
        joined, first = [row], no
    if joined and joined[0]:
        yield first, "".join(joined)


def split_line(row, no):
    m = re.match(r"[A-Za-z0-9-]{1,80}", row)
    if not m:
        return None
    at, params = m.end(), {}
    while p := PARAM.match(row, at):
        params.setdefault(p[1].upper(), CARET.sub(lambda c: {"n": "\n", "^": "^", "'": '"'}[c[1]], p[2].strip('"')))
        at = p.end()
    while row[at:at + 1] not in (":", ""):  # 규칙에 안 맞는 칸은 건너뛴다
        at += 1
    return Line(m[0].upper(), params, row[at + 1:], no) if row[at:at + 1] == ":" else None


def read_ics(text):
    """달력 덩어리들과, 읽지 못한 줄 수."""
    top, stack, bad = Part("TOP"), [], 0
    for no, row in unfold(text.lstrip("\ufeff")):
        line = split_line(row, no)
        if line is None:
            bad += bool(row.strip())
            continue
        kind = line.value.strip().upper()
        if line.name == "BEGIN":
            if len(stack) >= MAX_DEPTH:
                raise ValueError("덩어리가 너무 깊게 겹쳐 있어 읽지 않았습니다.")
            part = Part(kind)
            (stack[-1] if stack else top).parts.append(part)
            stack.append(part)
        elif line.name == "END":
            if any(p.kind == kind for p in stack):
                while stack.pop().kind != kind:
                    pass
        elif stack:
            stack[-1].lines.append(line)
        else:
            bad += 1
    found = [p for p in top.parts if p.kind == "VCALENDAR"]
    loose = [p for p in top.parts if p.kind in ("VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", "VTIMEZONE")]
    return found + ([Part("VCALENDAR", [], loose)] if loose else []), bad


def read_when(value):
    """(적힌 때, 하루 종일인지, 세계 표준시인지). 읽지 못하면 None."""
    m = WHEN.match(value.strip())
    if not m:
        return None
    try:
        y, mo, d = int(m[1]), int(m[2]), int(m[3])
        if m[4] is None:
            return datetime(y, mo, d), True, False
        return datetime(y, mo, d, int(m[4]), int(m[5]), min(int(m[6]), 59)), False, bool(m[7])
    except ValueError:
        return None


def read_offset(value):
    m = OFFSET.match(value.strip())
    if not m:
        return None
    gap = timedelta(hours=int(m[2]), minutes=int(m[3]), seconds=int(m[4] or 0))
    return -gap if m[1] == "-" else gap


def read_length(value):
    m = LENGTH.match(value.strip().upper())
    if not m or not any(m.groups()[1:]):
        return None
    w, d, h, mi, s = (int(x or 0) for x in m.groups()[1:])
    try:
        gap = timedelta(weeks=w, days=d, hours=h, minutes=mi, seconds=s)
    except OverflowError:
        return None
    return -gap if m[1] == "-" else gap


def rule_of(value):
    return {k.strip().upper(): v.strip().upper() for k, _, v in (x.partition("=") for x in value.split(";")) if v}


def nth_day(year, month, word):
    """`2SU`는 둘째 일요일, `-1SU`는 마지막 일요일."""
    m = re.match(r"([+-]?\d{1,2})?(MO|TU|WE|TH|FR|SA|SU)\Z", word)
    if not m or not 1 <= month <= 12:
        return None
    n, day = int(m[1] or 1), DAYS.index(m[2])
    if n > 0:
        first = date(year, month, 1)
        found = first + timedelta((day - first.weekday()) % 7 + 7 * (n - 1))
    else:
        last = (date(year + month // 12, month % 12 + 1, 1) if year < 9999 else date(9999, 12, 31)) - timedelta(1)
        found = last - timedelta((last.weekday() - day) % 7 + 7 * (-n - 1))
    return found if found.month == month else None


def last_start(rule_part, when):
    """이 덩어리(표준시나 서머타임)가 when 이전에 마지막으로 시작한 때. 읽지 못하는 규칙이면 ValueError."""
    begin = read_when(rule_part.value("DTSTART"))
    if not begin:
        raise ValueError
    begin = begin[0]
    starts = [begin]
    for line in rule_part.all("RDATE"):
        starts += [w[0] for v in line.value.split(",")[:500] if (w := read_when(v))]
    for line in rule_part.all("RRULE")[:20]:
        rule = rule_of(line.value)
        until = read_when(rule.get("UNTIL", ""))
        months = [int(x) for x in rule.get("BYMONTH", str(begin.month)).split(",") if x.isdigit()][:12]
        if rule.get("FREQ") != "YEARLY" or set(rule) - {"FREQ", "UNTIL", "BYMONTH", "BYDAY", "BYMONTHDAY", "BYHOUR", "BYMINUTE", "BYSECOND", "INTERVAL", "WKST", "COUNT"} or rule.get("INTERVAL", "1") != "1" or "COUNT" in rule:
            if until and until[0] < when - timedelta(400):  # 오래전에 끝난 규칙은 못 읽어도 지금의 차이와 관계가 없다
                continue
            raise ValueError
        near = min(when.year, until[0].year) if until else when.year
        for year in (near - 1, near):
            for month in months:
                day = found_day(rule, year, month, begin)
                at = datetime.combine(day, begin.time()) if day else None
                # UNTIL은 세계 표준시라, 바뀌기 전의 차이만큼 더해 견준다
                gap = read_offset(rule_part.value("TZOFFSETFROM")) or timedelta(0)
                if at and at >= begin and not (until and (at - gap if until[2] else at) > until[0]):
                    starts.append(at)
    before = [s for s in starts if s <= when]
    return max(before) if before else None


def found_day(rule, year, month, begin):
    days = [int(x) for x in rule.get("BYMONTHDAY", "").split(",") if re.fullmatch(r"\d{1,2}", x)]
    word = rule.get("BYDAY", "")
    try:
        if word and days:  # '8일부터 14일 사이의 일요일'처럼 적은 것
            return next((d for n in sorted(days) if (d := date(year, month, n)).weekday() == DAYS.index(word[-2:])), None)
        if word:
            return nth_day(year, month, word)
        return date(year, month, days[0] if days else begin.day)
    except (ValueError, OverflowError):
        return None


def offset_in(zone, when):
    """파일 안에 적힌 시간대(VTIMEZONE)로 본 세계 표준시와의 차이. 알 수 없으면 None."""
    best, first = None, None
    for p in zone.parts:
        if p.kind not in ("STANDARD", "DAYLIGHT"):
            continue
        try:
            start = last_start(p, when)
        except (ValueError, OverflowError):
            return None
        to = read_offset(p.value("TZOFFSETTO"))
        if to is None:
            return None
        if start is not None and (best is None or start > best[0]):
            best = start, to
        begin = read_when(p.value("DTSTART"))[0]
        if first is None or begin < first[0]:
            first = begin, read_offset(p.value("TZOFFSETFROM"))
    return best[1] if best else first[1] if first else None


def known_offset(name, when):
    """이 컴퓨터가 아는 시간대로 본 차이. 자료가 없으면(윈도우 등) None."""
    from zoneinfo import ZoneInfo
    name = WINDOWS.get(name.lower(), name)
    if name.startswith("/") and (m := re.search(r"/([A-Z][A-Za-z_]{2,20}(?:/[A-Z][A-Za-z_-]{1,40}){1,2})\Z", name)):  # /만든 곳/Europe/Berlin
        name = m[1].removeprefix("Tzfile/")
    if not re.fullmatch(r"[A-Za-z]{2,20}(?:/[A-Za-z_+-]{1,40}){0,2}", name):
        return None
    if name in ("Asia/Seoul", "Asia/Tokyo", "UTC"):  # 자료가 없어도 아는 것
        return timedelta(hours=0 if name == "UTC" else 9)
    try:
        return when.replace(tzinfo=ZoneInfo(name)).utcoffset()
    except (KeyError, ValueError, OSError, OverflowError):
        return None


@dataclass
class When:
    written: datetime
    day: bool = False  # 하루 종일
    zone: str = ""  # 적힌 시간대 이름
    utc: datetime | None = None
    offset: timedelta | None = None  # 쓴 차이
    told: timedelta | None = None  # 파일 안의 VTIMEZONE이 말하는 차이


def zones_of(cal):
    """{시간대 이름: VTIMEZONE 덩어리}"""
    return {p.text("TZID").strip(): p for p in cal.parts if p.kind == "VTIMEZONE"}


def when_of(line, zones):
    """때를 적은 줄 하나. zones는 zones_of(달력)"""
    got = read_when(line.value) if line else None
    if not got:
        return None
    at = When(got[0], got[1], line.params.get("TZID", "").strip())
    if at.day:
        return at
    if got[2]:
        at.offset = timedelta(0)
    elif at.zone:
        at.told = offset_in(zones[at.zone], at.written) if at.zone in zones else None
        at.offset = known_offset(at.zone, at.written)  # 이름을 아는 시간대면 파일 안의 설명보다 이름을 따르는 프로그램이 많다
        if at.offset is None:
            at.offset = at.told
    if at.offset is not None:
        try:
            at.utc = (at.written - at.offset).replace(tzinfo=timezone.utc)
        except OverflowError:
            pass
    return at
