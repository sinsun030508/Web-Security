"""날짜와 시각을 적은 글을 언어마다 어느 순간으로 읽는지 셈한다. 이 언어들을 부르지 않고 뜻만 옮겼다.

읽을 줄 아는 모양은 해가 네 자리인 숫자 날짜와, 뒤에 붙은 시각과 시간대뿐이다. 다른 모양은 Unknown.
"""

import re
from datetime import datetime, timedelta

LANGS = {
    "js": ("JavaScript", "new Date(글)"), "php": ("PHP", "strtotime(글)"), "ruby": ("Ruby", "Time.parse(글)"),
    "python": ("Python", "datetime.fromisoformat(글)"), "go": ("Go", "time.Parse(time.RFC3339, 글)"), "java": ("Java", "Instant.parse(글)"),
}
SHAPE = re.compile(
    r"(?:(?P<y>\d{4})(?P<s>[-/])(?P<m>\d\d)(?P=s)(?P<d>\d\d)|(?P<a>\d\d)(?P<r>[-/.])(?P<b>\d\d)(?P=r)(?P<z>\d{4}))"
    r"(?:(?P<gap>[T ])(?P<H>\d\d):(?P<M>\d\d)(?::(?P<S>\d\d)(?:\.(?P<f>\d{1,9}))?)?(?P<zone>Z|[+-]\d\d:?\d\d)?)?", re.A)
FIRST, LAST = 1990, 9000  # 이보다 앞은 서머타임과 옛 시간대 때문에 셈이 달라진다
START = datetime(1970, 1, 1)


class Unknown(ValueError):
    """읽을 줄 모르는 모양"""


class Text:
    def __init__(self, text):
        m = SHAPE.fullmatch(text)
        if not m:
            raise Unknown("이 모양은 언어마다 어떻게 읽는지 말할 수 없습니다.")
        self.iso = bool(m["y"])
        self.mark = m["s"] or m["r"]
        self.year = int(m["y"] or m["z"])
        if not FIRST <= self.year <= LAST:
            raise Unknown(f"{FIRST}년부터 {LAST}년까지만 볼 수 있습니다.")
        self.one, self.two = (int(m["m"]), int(m["d"])) if self.iso else (int(m["a"]), int(m["b"]))
        self.gap = m["gap"]
        self.hour, self.minute, self.second = int(m["H"] or 0), int(m["M"] or 0), int(m["S"] or 0)
        self.has_second = m["S"] is not None
        self.part = m["f"] or ""
        self.zone = m["zone"]
        self.offset = None
        if self.zone == "Z":
            self.offset = 0
        elif self.zone:
            self.offset = (int(self.zone[1:3]) * 60 + int(self.zone[-2:])) * (-1 if self.zone[0] == "-" else 1)
            if int(self.zone[1:3]) > 23 or int(self.zone[-2:]) > 59:
                raise Unknown("시간대가 하루를 넘습니다. 언어마다 어떻게 읽는지 말할 수 없습니다.")

    @property
    def milli(self):
        return int((self.part + "000")[:3])


def moment(year, month, day, hour, minute, second, milli, offset):
    """넘친 달과 날, 시각을 다음 것으로 넘겨서 1970년부터의 밀리초로 바꾼다."""
    year, month = year + (month - 1) // 12, (month - 1) % 12 + 1
    at = datetime(year, month, 1) + timedelta(days=day - 1, hours=hour, minutes=minute - offset, seconds=second)
    return (at - START) // timedelta(milliseconds=1) + milli


def days_in(year, month):
    return (datetime(year + month // 12, month % 12 + 1, 1) - timedelta(days=1)).day


def js(t, here):
    month, day = t.one, t.two  # 앞이 언제나 달이다
    if not 1 <= month <= 12 or not 1 <= day <= 31 or t.minute > 59 or t.second > 59 or t.hour > 24 or t.hour == 24 and (t.minute or t.second or t.milli):
        return None
    # 날짜만 있는 ISO 모양은 UTC로 읽고, 나머지는 이 컴퓨터의 시각으로 읽는다
    offset = t.offset if t.offset is not None else 0 if t.iso and t.mark == "-" and not t.gap else here
    return moment(t.year, month, day, t.hour, t.minute, t.second, t.milli, offset)


def php(t, here):
    month, day = (t.one, t.two) if t.iso or t.mark == "/" else (t.two, t.one)
    if month > 12 or day > 31 or t.minute > 59 or t.hour > 24 or t.second > 60:
        return None
    return moment(t.year, month, day, t.hour, t.minute, t.second, 0, here if t.offset is None else t.offset)


def ruby(t, here):
    month, day = (t.one, t.two) if t.iso else (t.two, t.one)
    year, hour, minute, second, offset = t.year, t.hour, t.minute, t.second, t.offset
    if offset is not None:  # 시간대를 먼저 덜고 나서 범위를 본다
        carry, sign = 0, -1 if offset > 0 else 1
        if part := abs(offset) % 60:
            carry, minute = divmod(minute + sign * part, 60)
        days, hours = divmod(abs(offset) // 60 + sign * carry, 24)
        carry = 0
        if hours:
            carry, hour = divmod(hour + sign * hours, 24)
        carry += sign * days
        if carry and offset < 0:
            day += carry
            if month < 13 and day > (31 if month < 1 else days_in(year, month)):
                month, day = month + 1, 1
                if month > 12:
                    year, month = year + 1, 1
        elif carry:
            day += carry
            if day < 1:
                month -= 1
                if month < 1:
                    year, month = year - 1, 12
                day = days_in(year, month)
    if not 1 <= month <= 12 or not 1 <= day <= 31 or minute > 59 or second > 60 or hour > 24 or hour == 24 and (minute or second):
        return None
    return moment(year, month, day, hour, minute, second, t.milli, here if offset is None else 0)


def is_real(t):
    return 1 <= t.one <= 12 and 1 <= t.two <= days_in(t.year, t.one)


def python(t, here):
    if not t.iso or t.mark != "-" or not is_real(t) or t.hour > 23 or t.minute > 59 or t.second > 59:
        return None
    return moment(t.year, t.one, t.two, t.hour, t.minute, t.second, t.milli, here if t.offset is None else t.offset)


def go(t, here):
    if not t.iso or t.mark != "-" or t.gap != "T" or not t.has_second or t.offset is None or t.zone != "Z" and ":" not in t.zone or not is_real(t) or t.hour > 23 or t.minute > 59 or t.second > 59:
        return None
    return moment(t.year, t.one, t.two, t.hour, t.minute, t.second, t.milli, t.offset)


def java(t, here):
    leap = (t.hour, t.minute, t.second) == (23, 59, 60)  # 윤초는 바로 앞 초로 읽는다
    if not t.iso or t.mark != "-" or t.gap != "T" or not t.has_second or t.offset is None or abs(t.offset) > 18 * 60 or t.zone != "Z" and ":" not in t.zone or not is_real(t) or t.minute > 59 or t.second > 59 and not leap or t.hour > 24 or t.hour == 24 and (t.minute or t.second or t.part.strip("0")):
        return None
    return moment(t.year, t.one, t.two, t.hour, t.minute, t.second - leap, t.milli, t.offset)


READ = {"js": js, "php": php, "ruby": ruby, "python": python, "go": go, "java": java}


def read(text, here=0):
    """언어마다 읽은 순간(1970년부터의 밀리초). 못 읽으면 None. here는 서버의 시간대(분)"""
    t = Text(text)
    return {lang: READ[lang](t, here) for lang in LANGS}
