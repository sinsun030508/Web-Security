"""남이 쓴 HTML을 `iframe`의 srcdoc으로 보여 주면서 sandbox가 없거나, 있어도 풀려 있는 곳을 찾는다.

srcdoc에 값이 끼워질 때만 알린다. 고정된 글이거나, 값을 걸러 넣는 이름의 함수를 거치면 알리지 않는다.
"""

import re

LANGS = {"js", "html", "php", "ruby"}
TAG = re.compile(r"<iframe\b((?:=>|[^>]){0,1500})", re.I)
FILLED = re.compile(r"(?:^|[\s:\[])srcdoc\]?\s{0,3}=\s{0,3}(?:\{([^\n]{0,300})|[\"']?((?:\{\{|\{!!|<\?|<%|\$\{)[^\n]{0,300}))", re.I)
BOUND = re.compile(r"(?:(?:^|\s)(?:v-bind)?:|\[(?:attr\.)?)srcdoc\]?\s{0,3}=\s{0,3}\"([^\"\n]{1,300})", re.I)
BOX = re.compile(r"(?:^|\s)(?:v-bind)?:?\[?(?:attr\.)?sandbox\b\]?(?:\s{0,3}=\s{0,3}(?:\{\s{0,3})?([\"'`])([^\"'`\n]{0,400}))?", re.I)
SET = re.compile(r"\b(\w{1,40})\.srcdoc\s{0,3}=(?!=)\s{0,3}([^\n]{1,300})")
FIXED = re.compile(r"[\"'`](?:[^\"'`$\n]|\$(?!\{)){0,300}[\"'`]\s{0,3};?\s*|null;?\s*|undefined;?\s*")
CLEANED = re.compile(r"sanitiz|purif|escape", re.I)


def open_box(words):
    given = set(words.lower().split())
    return {"allow-scripts", "allow-same-origin"} <= given


def add_frames(text, out):
    if "srcdoc" not in text.lower():
        return
    line = lambda at: text.count("\n", 0, at) + 1
    for m in TAG.finditer(text):
        inside = m[1]
        value = BOUND.search(inside) or FILLED.search(inside)
        if not value or CLEANED.search(value[0]) or (value[1] or "").strip().startswith(("\"", "'")):
            continue
        box = BOX.search(inside)
        if not box or box[2] is not None and open_box(box[2]):
            out.add("openframe", line(m.start(1) + value.start()), "중간", unsure=not box)
    if out.lang == "js" and "sandbox" not in text:
        for m in SET.finditer(text):
            if not FIXED.fullmatch(m[2]) and not CLEANED.search(m[2]):
                out.add("openframe", line(m.start()), "중간", unsure=True)
