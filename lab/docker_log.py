"""컨테이너가 남긴 기록에서 도커, compose, 쿠버네티스가 줄마다 붙인 앞머리를 벗긴다. 안에 든 기록은 다른 도구가 읽는다.

줄 번호가 원래 파일과 같게 남도록 줄을 없애지 않고, 남의 줄은 빈 줄로 둔다.
"""

import json
import re

from lab.access_log import COLOR, is_row

NAME = re.compile(r"([\w.-]{1,100}?) {1,60}\|(?: |$)")  # docker compose logs
NUMBERED = re.compile(r"[-_]\d{1,4}$")
POD = re.compile(r"\[pod/([\w./-]{1,300})\] ")  # kubectl logs --prefix
STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7,9}(?:Z|[+-]\d\d:\d\d)) (?:(?:stdout|stderr) [FP] )?")  # docker logs -t, 쿠버네티스 노드의 기록
KUBE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{1,9}(?:Z|[+-]\d\d:\d\d) (?:stdout|stderr) [FP] ")
CLOCK = re.compile(r"\d\d:\d\d:\d\d")
# 컨테이너가 켜지면서 적는 줄과 접속 기록에 섞여 나오는 nginx의 다른 기록
SETUP = re.compile(r"/docker-entrypoint|\S{0,200}docker-entrypoint\.sh:|\d{4}/\d\d/\d\d [\d:]{8} \[")


JSON = re.compile(r'\{"log": ?"')


def json_row(row):
    """도커가 노드에 남기는 json-file 한 줄 → (시각, 글)"""
    if JSON.match(row):
        try:
            found = json.loads(row)
        except (ValueError, RecursionError):
            return None
        if isinstance(found.get("log"), str):
            when = found.get("time")
            return when if isinstance(when, str) else "", found["log"].rstrip("\r\n").replace("\n", " ")
    return None


def names_of(rows):
    """줄마다 붙은 컨테이너의 이름과 나머지. 앞머리가 아니면 빈 목록."""
    for shape in (POD, NAME):
        found = [shape.match(row) for row in rows]
        full = [m for m, row in zip(found, rows) if row.strip()]
        if full and sum(map(bool, full)) >= max(1, 0.95 * len(full)) and full[0] and (shape is POD or any(NUMBERED.search(m[1]) for m in full if m)):
            return [(m[1], row[m.end():]) if m else ("", "") for m, row in zip(found, rows)]
    return []


def strip_time(rows):
    """안에 든 글에 제 시각이 있으면 도커가 붙인 시각을 떼고, 없으면 시각을 남긴다. 벗길 것이 없으면 None."""
    first = next((row for row in rows if row.strip()), "")
    if JSON.match(first) and json_row(first):
        pairs = [json_row(row) or ("", "") for row in rows]
    elif STAMP.match(first) or KUBE.match(first):
        pairs = [(row[:m.end()].split(" ")[0], row[m.end():]) if (m := STAMP.match(row) or KUBE.match(row)) else ("", row) for row in rows]
    else:
        return None
    own = any(CLOCK.search(text) or text.startswith("{") for _when, text in pairs[:2000])
    return [text if own or not text.strip() else f"{when} {text}" for when, text in pairs]


def boxes(text):
    """[(컨테이너의 이름, 앞머리를 벗긴 글)]. 컨테이너의 기록이 아니면 빈 목록."""
    if not re.match(r'\s{0,100}(?:\x1b|\{"log": ?"|\d{4}-\d\d-\d\dT|\[pod/|[\w.-]{1,100} {1,60}\|)', text.lstrip("\ufeff")[:400]):
        return []
    rows = [row.rstrip("\r") for row in COLOR.sub("", text.lstrip("\ufeff")).split("\n")]
    named = names_of(rows)
    if not named:
        plain = strip_time(rows)
        return [("", "\n".join(plain))] if plain else []
    out = []
    for name in list(dict.fromkeys(name for name, _row in named if name))[:50]:
        own = [row if who == name else "" for who, row in named]
        out.append((name, "\n".join(strip_time(own) or own)))
    return out


def log_rows(text):
    """무슨 기록인지 알아볼 때 볼 줄: 켜질 때 적은 줄과 시각이 없는 줄을 뺀다."""
    rows = [row for row in text[:2_000_000].split("\n") if row.strip()]
    return "\n".join([row for row in rows if (CLOCK.search(row) or row.startswith("{")) and not SETUP.match(row)][:200]) or "\n".join(rows[:200])


def unwrap(text, fits):
    """fits: 이 도구가 읽는 기록인지 보는 함수. 여러 컨테이너가 섞였으면 읽을 수 있는 것만 남긴다."""
    found = boxes(text)
    if not found:
        return text
    mine = [inner for _name, inner in found if fits(log_rows(inner))] or [inner for _name, inner in found]
    return mine[0] if len(mine) == 1 else "\n".join(next((row for row in rows if row), "") for rows in zip(*(inner.split("\n") for inner in mine)))


def web_rows(text):
    """접속 기록으로 보이는지."""
    rows = [row for row in text[:20_000].split("\n") if row.strip()][:20]
    return bool(rows) and sum(map(is_row, rows)) * 2 >= len(rows)
