"""캐시 살펴보기: 응답을 브라우저와 중간 캐시가 저장하는지, 얼마나 다시 쓰는지, 다른 사람에게도 주는지 보여 준다.

사이트에 접속하지 않는다. 붙여 넣은 요청과 응답의 헤더만 보고, 저장하지 않는다.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from flask import render_template, request

from lab.cache_rules import ASKS, FOREVER, FRESH, NEVER, Kept, Reply, age_of, browser, moment, nginx, orders, shared
from lab.cors_tool import read_talks
from lab.pcap_base import SESSION_COOKIE, SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT = 300_000
OWN_PAGE = re.compile(r"/(?:me|my|mypage|my-page|account|profile|orders?|cart|admin|settings|inbox|messages|wallet|billing)(?=[/?.]|\Z)", re.I)
FILE_NAME = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|webp|woff2?|txt|pdf)\Z", re.I)
STORES = ("x-cache", "cf-cache-status", "x-cache-status", "x-proxy-cache", "x-varnish-cache", "x-vercel-cache")


@dataclass
class Row:
    what: str
    keepers: list  # (누가, 결과, 얼마나, 까닭)
    personal: list
    marks: list


@dataclass
class Looked:
    rows: list
    findings: list
    notes: list


def spell(n):
    if n >= FOREVER:
        return "지울 때까지"
    for size, name in ((86400, "일"), (3600, "시간"), (60, "분")):
        if n >= 2 * size:
            return f"{n // size:,}{name}"
    return f"{n}초"


def is_cache(text):
    """저장된 답인지 보려고 넣은 글: 요청과 응답이 함께 있고, 캐시가 남긴 헤더가 있다."""
    head = text[:50_000]
    return bool(re.search(r"^[ \t]*(?:> )?(?:GET|HEAD)[ \t]+(?:https?://|/)\S*", head, re.M) and re.search(r"^[ \t]*(?:< )?HTTP/[\d.]{1,3}[ \t]+\d{3}", head, re.M)
                and re.search(r"^[ \t]*(?:< )?(?:age:[ \t]*\d|(?:" + "|".join(STORES) + "):)", head, re.I | re.M))


class Look:
    def __init__(self, replies, now):
        self.replies, self.now, self.found = replies, now, {}

    def tell(self, severity, title, proof, why, fix, good=""):
        found = self.found.setdefault(title, Finding(severity, title, [], why, fix, good))
        if len(found.proof) < 12 and (proof := clean(proof, 260)) not in found.proof:
            found.proof.append(proof)

    def look(self):
        rows = [self.one(r) for r in self.replies]
        return Looked(rows, sorted(self.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), [])

    def personal(self, r):
        """이 답이 한 사람의 것으로 보이는 까닭."""
        out = []
        names = [v.partition("=")[0].strip() for n, v in r.headers if n.lower() == "set-cookie"]
        if login := next((n for n in names if SESSION_COOKIE.search(n) and not re.search(r"csrf|xsrf", n, re.I)), ""):
            out.append(f"로그인 쿠키(`{clean(login, 40)}`)를 줍니다")
        if r.sent("authorization"):
            out.append("요청에 `Authorization`이 있습니다")
        sent = [p.partition("=")[0].strip() for p in r.sent("cookie").split(";")]
        if any(SESSION_COOKIE.search(n) and not re.search(r"csrf|xsrf", n, re.I) for n in sent):
            out.append("요청에 로그인 쿠키가 있습니다")
        if OWN_PAGE.search(urlsplit(r.url).path):
            out.append("주소가 자기 화면처럼 보입니다")
        return out

    def one(self, r):
        path = urlsplit(r.url).path or "/"
        what = f"{r.method} {r.url.partition('?')[0]}  {r.status}"
        mine, together, server = browser(r, self.now), shared(r, self.now), nginx(r, self.now)
        own, said = self.personal(r), orders(r.get("cache-control"))
        line = f"{r.method} {path}  Cache-Control: {r.get('cache-control') or '없음'}"
        hit = next((f"{n}: {r.get(n)}" for n in STORES if re.search(r"\b(?:hit|stale|updating)\b", r.get(n) or "", re.I)), "")
        kind = (r.get("content-type") or "").lower()
        if FILE_NAME.search(path) and not re.search("html|json", kind):  # 그림과 스크립트에도 쿠키는 실려 간다
            own = [x for x in own if x.startswith("로그인 쿠키")]
        strong = [x for x in own if not x.startswith("주소")]
        given = any(x.startswith("로그인 쿠키") for x in own)
        if FILE_NAME.search(path) and "html" in kind and own and (hit or together.state == FRESH):
            self.tell(HIGH, "파일처럼 보이는 주소의 로그인 화면", f"{line}, Content-Type: {kind}", "주소는 파일로 끝나는데 내용은 화면입니다. 주소의 끝만 보고 저장하는 캐시라면, 이런 링크를 누른 사람의 화면이 남아 누구에게나 나갑니다(웹 캐시 속이기).", "모르는 주소에는 404로 답하고, 캐시는 파일만 있는 폴더에만 켭니다.", "Cache-Control: no-store")
        if hit and strong:
            self.tell(HIGH if given or len(own) > len(strong) or r.sent("authorization") else MIDDLE, "저장해 둔 답이 로그인한 사람에게 나감", f"{line}  {hit}", "이 답은 앱이 이번에 만든 것이 아니라 앞사람이 받은 것입니다. 한 사람의 내용이 들어 있었다면 다른 사람도 보았습니다. 이 주소의 답이 누구에게나 같다면 괜찮습니다. 헤더만으로는 알 수 없습니다.", "캐시를 먼저 비우고, 이 주소에 `no-store`를 붙입니다. 저장된 동안 누가 받았는지 캐시의 기록에서 찾습니다.", "Cache-Control: no-store")
        elif strong and together.state == FRESH and (together.seconds or "public" in said):
            self.tell(HIGH if given or together.seconds and {"public", "s-maxage"} & said.keys() else MIDDLE, "한 사람의 답을 모두에게 저장하게 함", f"{line}  ({strong[0]})", ("이 답을 저장한 캐시는 다음 사람에게 같은 로그인 쿠키를 줍니다. 그 사람은 앞사람의 계정으로 들어가게 됩니다. " if given else "") + "중간의 캐시는 주소가 같으면 누가 물었는지 보지 않고 저장한 것을 줍니다. `Set-Cookie`가 있으면 저장하지 않는 캐시도 많지만, 표준이 막지는 않습니다.", "로그인한 사람의 답과 쿠키를 주는 답에는 `no-store`를 붙입니다. 꼭 빠르게 하려면 `private`으로 그 사람의 브라우저에만 둡니다.", "Cache-Control: no-store")
        if own and mine.state != NEVER:
            if "no-cache" in said:
                self.tell(LOW, "`no-cache`를 저장 금지로 여김", line, "`no-cache`는 쓰기 전에 물으라는 뜻이라 답은 디스크에 남습니다. 저장하지 말라는 말은 `no-store`입니다.", "남으면 안 되는 화면이면 `no-store`로 바꿉니다.", "Cache-Control: no-store")
            else:
                self.tell(LOW, "로그인한 화면이 브라우저에 남음", line, "함께 쓰는 컴퓨터에서는 로그아웃한 뒤에도 디스크에 남은 답을 볼 수 있습니다." + (" 아무것도 적지 않아도 브라우저는 저장합니다." if not said else ""), "계좌나 진료처럼 남으면 안 되는 화면에는 `no-store`를 붙입니다. 다른 화면이라면 급하지 않습니다.", "Cache-Control: no-store")
        vary = {w.strip().lower() for w in (r.get("vary") or "").split(",")}
        if together.state == FRESH or hit:
            for needs, has, label in (("origin", (r.get("access-control-allow-origin") or "*") != "*", "`Access-Control-Allow-Origin`에 출처를 적었습니다"), ("accept-encoding", bool(r.get("content-encoding")), "답을 압축했습니다"), ("accept-language", bool(r.get("content-language")) and bool(r.sent("accept-language")), "언어를 적었습니다")):
                if has and needs not in vary and "*" not in vary:
                    self.tell(MIDDLE if needs == "origin" else LOW, f"`Vary: {needs.title()}`이 없음", f"{line}  {label.replace('`', '')}", "캐시는 주소와 `Vary`에 적힌 요청 헤더가 같으면 같은 답을 줍니다. 요청에 따라 답이 달라지는데 적지 않으면, 앞사람에게 맞춘 답이 다음 사람에게 나갑니다. 언제나 같은 답이라면 필요 없습니다.", "답을 달라지게 하는 요청 헤더를 모두 적습니다.", f"Vary: {needs.title()}")
        if r.status >= 500 and together.state == FRESH and together.seconds:
            self.tell(MIDDLE, "오류 화면을 저장하게 함", line + f"  {r.status}", "잠깐 난 오류가 저장된 동안 모두에게 이어집니다. 오류를 일부러 일으킬 수 있으면 사이트를 멈추는 데 쓰입니다.", "5로 시작하는 응답에는 `no-store`를 붙입니다.", "Cache-Control: no-store")
        if r.status in (301, 308) and mine.seconds >= FOREVER:
            self.tell(LOW, "지울 때까지 기억하는 이동", f"{line}  {r.status}", "기간이 없는 영구 이동은 브라우저가 스스로 지울 때까지 남습니다. 잘못 보냈거나 도메인을 팔았을 때 사용자 쪽에서 되돌릴 방법이 거의 없습니다.", "처음에는 기간을 짧게 적고, 맞는 것을 확인한 뒤 늘립니다.", "Cache-Control: max-age=3600")
        if "html" in kind and not own and mine.state == FRESH and 86400 < mine.seconds < FOREVER:
            self.tell(LOW, "화면을 오래 저장함", f"{line}  {spell(mine.seconds)}", "고친 화면을 내보내도 그동안은 옛 화면을 씁니다. 스크립트의 구멍을 고쳤을 때도 마찬가지입니다.", "화면은 `no-cache`로 쓸 때마다 묻고, 이름에 지문이 든 파일만 오래 둡니다.", "Cache-Control: no-cache")
        if re.search(r"(?:max-age|s-maxage)(?:\s*=\s*\"|\s+=|=\s+)", r.get("cache-control") or "", re.I):
            self.tell(LOW, "브라우저가 읽지 못하는 기간", line, "크로미움은 숫자에 따옴표를 두르거나 `=` 둘레를 띄우면 없는 것으로 봅니다. 캐시마다 다르게 읽어 어디서는 저장되고 어디서는 안 됩니다.", "`max-age=600`처럼 붙여 적습니다.")
        marks = [x for x in (hit, f"Age: {r.first('age')}" if r.first("age") else "", f"Vary: {r.get('vary')}" if r.get("vary") else "") if x]
        return Row(clean(what, 200), [self.cell("브라우저", mine), self.cell("표준을 따르는 공용 캐시", together), self.cell("nginx (기본 설정)", server)], own, [clean(m, 120) for m in marks])

    @staticmethod
    def cell(who, kept: Kept):
        return who, kept.state, spell(kept.seconds) if kept.state == FRESH and kept.seconds else "캐시마다 다름" if kept.state == FRESH else "", kept.why


def look_cache(text, now=None):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 요청과 응답의 헤더만 넣어 주세요.")
    replies = [Reply(t.ask.method, t.ask.headers, t.answer.status, t.answer.headers, t.ask.url) for t in read_talks(text) if t.answer and not t.probe and t.answer.headers]
    if not replies:
        raise ValueError("응답 헤더를 찾지 못했습니다. `HTTP/1.1 200 OK`로 시작하는 응답을, 있으면 요청과 함께 넣어 주세요.")
    dates = [d for r in replies if (d := moment(r.first("date")))]
    looked = Look(replies, now or (max(dates) if dates else datetime.now(timezone.utc))).look()
    if dates:
        looked.notes.append("적어 둔 `Date`를 지금으로 보고 셌습니다.")
    if any(age_of(r, max(dates) if dates else datetime.now(timezone.utc)) > 0 for r in replies):
        looked.notes.append("`Age`나 `Date`만큼 이미 지난 시간은 뺐습니다.")
    return looked


SAMPLE = """\
GET /api/me HTTP/1.1
Host: www.shop.example
Cookie: sid=8f14e45f

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: public, max-age=300
Set-Cookie: sid=1b6453892473a467; Path=/; HttpOnly
X-Cache: HIT
Age: 41

GET /mypage HTTP/1.1
Host: www.shop.example
Cookie: sid=8f14e45f

HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Cache-Control: no-cache

GET /static/app.3f9a1c.js HTTP/1.1
Host: www.shop.example

HTTP/1.1 200 OK
Content-Type: text/javascript
Cache-Control: public, max-age=31536000, immutable

GET /old-event HTTP/1.1
Host: www.shop.example

HTTP/1.1 301 Moved Permanently
Location: https://event.example/
"""


def register(app):
    @app.route("/tools/cache", methods=["GET", "POST"])
    def cache_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_cache(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("cache_tool.html", looked=looked, error=error, text=text, states={NEVER: NEVER, ASKS: ASKS, FRESH: FRESH})
