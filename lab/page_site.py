"""페이지 분석을 여러 페이지로 넓힌 것: 취약·안전 비교와 사이트 지도."""

import difflib
import re
import urllib.error
import urllib.parse
from collections import Counter

from flask import render_template, request

from lab import lessons
from lab.deep import TOPICS
from lab.page_analyze import analyze_page, fetch_page
from lab.pcap_base import SEVERITY_ORDER, clean

MAX_PAGES = 1000
MAX_DIFF = 300
# 여는 것만으로 무언가 바꿀 수 있는 주소, 파일, 캡처 보고서는 따라가지 않는다.
SKIP = re.compile(r"/(static|captures|report)/|\.pcap$|logout|delete|remove|reset|clear", re.I)


def crawl(base: str):
    """첫 화면부터 사이트 안의 링크를 따라가며 페이지마다 분석한다. 값이 붙은 주소는 빼고 연다."""
    waiting, seen, rows = ["/"], {"/"}, []
    while waiting and len(rows) < MAX_PAGES:
        path = waiting.pop(0)
        url = base + path
        try:
            status, headers, source = fetch_page(url)
        except (urllib.error.URLError, OSError, ValueError):
            continue
        if "html" not in dict(headers).get("Content-Type", ""):
            continue
        page = analyze_page(source, url, headers)
        rows.append((path, status, page))
        for link in page.inside:
            if link not in seen and link.startswith("/") and not SKIP.search(link):
                seen.add(link)
                waiting.append(link)
    return rows, len(waiting)


def html_diff(left: str, right: str):
    """바뀐 줄만 (종류, 글). 새로 열 때마다 달라지는 토큰 값은 같은 것으로 본다."""
    def lines(text):
        text = re.sub(r'(name="csrf_token" value=")[^"]*', r"\1…", text)
        return [line.strip() for line in text.splitlines() if line.strip()][:3000]
    found = []
    for line in difflib.unified_diff(lines(left), lines(right), n=0, lineterm=""):
        if line[:3] in ("---", "+++") or line[:2] == "@@":
            continue
        found.append(("bad" if line[0] == "-" else "good", clean(line[1:], 300)))
    return found


def register(app):
    def base():
        return f"{request.scheme}://{request.host}"

    @app.get("/page/site")
    def page_site():
        if not request.args.get("run"):
            return render_template("page_site.html", rows=None)
        rows, left = crawl(base())
        shown = []
        topics = Counter()
        for path, status, page in rows:
            counts = Counter(i.severity for i in page.issues)
            shown.append((path, status, page, [(s, counts[s]) for s in SEVERITY_ORDER if counts[s]]))
            topics.update({topic for _w, i in page.surface for topic, _why, _fix in i.guesses})
        shown.sort(key=lambda row: [-dict(row[3]).get(s, 0) for s in SEVERITY_ORDER])
        return render_template("page_site.html", rows=shown, left=left, base=base(), names=TOPICS,
                               topics=topics.most_common())

    @app.route("/page/diff", methods=["GET", "POST"])
    def page_diff():
        """고치기 전과 후의 소스를 붙여 넣어 비교한다."""
        before, after = (request.form.get(name, "") for name in ("before", "after"))
        result = None
        if before and after:
            old, new = analyze_page(before).issues, analyze_page(after).issues
            was, now = (Counter(i.title for i in found) for found in (old, new))
            changed = html_diff(before, after)
            result = {"fixed": list((was - now).items()), "added": list((now - was).items()),
                      "same": list((was & now).items()), "severity": {i.title: i.severity for i in old + new},
                      "diff": changed[:MAX_DIFF], "more": max(0, len(changed) - MAX_DIFF)}
        return render_template("page_diff.html", result=result, tried=request.method == "POST")

    @app.get("/page/compare")
    def page_compare():
        lab = next((x for x in lessons.LABS if x.key == request.args.get("key")), None)
        result = error = None
        if lab:
            try:
                sides = []
                for kind in ("vulnerable", "safe"):
                    url = f"{base()}/{kind}/{lab.key}"
                    _status, headers, source = fetch_page(url)
                    sides.append((analyze_page(source, url, headers), source))
                (bad, bad_html), (good, good_html) = sides
                left = {i.title for i in good.issues}
                changed = html_diff(bad_html, good_html)
                result = {
                    "fixed": [i for i in bad.issues if i.title not in left],
                    "same": [i for i in good.issues],
                    "headers": [(name, was, now) for (name, was, _w), (_n, now, _w2)
                                in zip(bad.headers, good.headers) if was != now],
                    "diff": changed[:MAX_DIFF], "more": max(0, len(changed) - MAX_DIFF)}
            except (urllib.error.URLError, OSError, ValueError) as exc:
                error = f"페이지를 가져오지 못했습니다: {exc}"
        return render_template("page_compare.html", labs=lessons.LABS, lab=lab, result=result, error=error)
