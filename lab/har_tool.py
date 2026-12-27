"""고객센터나 개발자에게 보낼 HAR 파일 살펴보기: 안에 든 로그인 쿠키, 토큰, 비밀번호를 찾고 가린 파일을 만들어 준다.

값은 결과에 담지 않고 이름과 자리만 보여 준다. 올린 파일도, 가린 파일도 저장하지 않는다.
"""

import base64
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask import Response, render_template, request

from lab.har_clean import KINDS, SESSION, TRACK, clean_har, host_of
from lab.key_tool import letters
from lab.pcap_base import SEVERITY_ORDER
from lab.pdf_tool import safe
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
SHOW = 8
KOREA = timezone(timedelta(hours=9))
PEOPLE = ("EMAIL", "PHONE", "RRN", "CARD")


@dataclass
class Looked:
    facts: list
    findings: list
    rows: list  # (종류, 이름, 어디, 요청 번호, 언제까지)
    notes: list = field(default_factory=list)


def is_har(text) -> bool:
    return bool(re.match(r"\ufeff?\s{0,20}\{\s{0,20}\"log\"\s{0,20}:\s{0,20}\{", text)) and '"entries"' in text


def when(hit, now):
    if "until" in hit.extra:
        end = datetime.fromtimestamp(hit.extra["until"], KOREA)
        return f"{'끝남' if end.timestamp() < now else '아직 통함'} ({end:%Y-%m-%d %H:%M}까지)"
    return "로그아웃하거나 바꾸기 전까지" if hit.kind in ("COOKIE", "TOKEN", "PASSWORD", "KEY") else "-"


def look_har(text, now=None) -> Looked:
    now = now or datetime.now(timezone.utc).timestamp()
    if not text.strip():
        raise ValueError("HAR 파일을 고르거나 내용을 붙여 넣어 주세요.")
    _done, work = clean_har(text)
    groups = defaultdict(list)
    for hit in work.hits:
        groups[hit.tag].append(hit)
    firsts = [got[0] for got in groups.values()]
    out, taken = [], set()

    def add(severity, title, test, why, fix):
        got = [h for h in firsts if h.tag not in taken and test(h)]
        if not got:
            return
        taken.update(h.tag for h in got)
        rows = list(dict.fromkeys(f"{h.host or '(목록)'}  {h.place}  {h.name}" for h in got))
        out.append(Finding(severity, title, [safe(r, 200) for r in rows[:SHOW]] + ([f"밖에 {len(rows) - SHOW}개"] if len(rows) > SHOW else []), why, fix))

    def seen(hit, *places):
        return any(h.place.startswith(places) for h in groups[hit.tag])

    def over(hit):
        return 0 < hit.extra.get("until", 0) < now

    add(HIGH, "입력한 비밀번호가 그대로 들어 있음", lambda h: h.kind == "PASSWORD", "로그인하는 동안 기록을 켜 두면, 화면에는 점으로 보이던 비밀번호와 인증 번호가 글자 그대로 저장됩니다. HTTPS였어도 같습니다.",
        "이미 보냈다면 그 비밀번호를 바꿉니다. 같은 비밀번호를 쓰는 다른 곳도 바꿉니다. 다음에는 **로그인한 뒤에** 기록을 켭니다.")
    add(HIGH, "로그인한 채로 들어갈 수 있는 쿠키", lambda h: h.kind == "COOKIE" and SESSION.search(h.name) and not TRACK.search(h.name) and not over(h),
        "이 쿠키를 자기 브라우저에 넣은 사람은 **비밀번호도 2단계 인증도 없이** 내 계정으로 들어갑니다. 로그인을 이미 마친 표이기 때문입니다.", "이미 보냈다면 그 사이트에서 '모든 기기에서 로그아웃'을 누릅니다. 창만 닫으면 서버의 로그인은 끝나지 않습니다.")
    add(HIGH, "로그인 토큰이 들어 있음", lambda h: h.kind == "TOKEN" and not over(h) and (seen(h, "요청 헤더") and not any(w in h.name.lower() for w in ("csrf", "xsrf")) or h.extra.get("jwt") or any(w in h.name.lower() for w in ("access", "refresh", "session", "id_token", "auth"))) and not seen(h, "주소"),
        "토큰을 가진 사람은 끝나는 때까지 내 이름으로 요청을 보냅니다. `refresh_token`은 새 토큰을 계속 받는 열쇠라 더 오래갑니다. 크롬이 '정리한' 파일은 `Authorization`과 쿠키만 빼므로, `X-Api-Key` 같은 헤더와 본문의 토큰은 남습니다.",
        "이미 보냈다면 로그아웃하고, 직접 만든 API 열쇠는 새로 만들고 옛것을 지웁니다.")
    add(HIGH, "서비스의 비밀 열쇠가 들어 있음", lambda h: h.kind == "KEY", "모양이 널리 알려진 서비스의 열쇠입니다. 사람의 로그인과 달리 기한이 없는 것이 많습니다.", "열쇠를 만든 화면에서 새것으로 바꾸고 옛것을 지웁니다.")
    add(MIDDLE, "주소에 든 토큰", lambda h: h.kind == "TOKEN" and not over(h) and seen(h, "주소"), "물음표 뒤나 경로에 적힌 토큰입니다. 재설정 링크, 초대 링크, 서명한 내려받기 주소가 여기에 듭니다. 주소는 HAR뿐 아니라 방문 기록과 서버의 기록에도 남습니다.",
        "가린 파일을 보냅니다. 내가 만든 사이트라면 토큰을 주소에서 헤더나 본문으로 옮깁니다.")
    add(LOW, "기한이 끝난 토큰", lambda h: h.kind in ("TOKEN", "COOKIE") and over(h), "안에 적힌 기한이 지났습니다. 바로 쓰이지는 않지만, 안에 이메일이나 회원 번호가 적혀 있을 때가 많습니다.", "가린 파일을 보내면 충분합니다.")
    add(LOW, "그 밖의 한 번 쓰는 값", lambda h: h.kind == "TOKEN", "CSRF 토큰처럼 이것만으로는 로그인하지 못하는 값입니다. 쿠키와 함께 새면 쓸모가 생깁니다.", "가린 파일을 보내면 충분합니다.")
    add(MIDDLE, "사람의 정보가 들어 있음", lambda h: h.kind in PEOPLE, "요청이나 응답에 메일 주소, 전화번호, 주민등록번호, 카드 번호가 있습니다. 관리자 화면에서 저장했다면 **다른 회원의 정보**일 수도 있습니다.", "가린 파일을 보냅니다. 이름과 집 주소는 이 도구가 알아보지 못하니, 본문까지 뺀 파일이 더 안전합니다.")
    add(LOW, "그 밖의 쿠키", lambda h: h.kind == "COOKIE", "이름만 보아서는 로그인과 관계없는 쿠키입니다. 이름이 평범한 로그인 쿠키도 있어 모두 가립니다.", "가린 파일을 보내면 충분합니다.")
    shown = sorted(firsts, key=urgent)
    rows = [(KINDS[h.kind], safe(h.name, 60), h.place, ", ".join(dict.fromkeys(str(x.entry) for x in groups[h.tag] if x.entry))[:40] or "-", when(h, now)) for h in shown[:100]]
    notes = [f"표에는 {len(shown)}개 가운데 앞의 100개만 적었습니다."] if len(shown) > 100 else []
    har = json.loads(text.lstrip("\ufeff"))
    entries = [e for e in har["log"]["entries"] if isinstance(e, dict)]
    if entries and not any(h.kind == "COOKIE" for h in work.hits) and not any(h.name.lower() == "authorization" for h in work.hits):
        notes.append("쿠키와 `Authorization` 헤더가 하나도 없습니다. 크롬이 '정리한' 파일이거나 로그인하지 않은 기록입니다. 크롬은 그 두 가지와 `Set-Cookie`만 빼고, 주소와 본문, 다른 이름의 헤더는 그대로 둡니다.")
    maker = har["log"].get("creator")
    maker = maker if isinstance(maker, dict) else {}
    facts = [("만든 것", safe(" ".join(str(maker.get(k) or "") for k in ("name", "version")).strip() or "(적혀 있지 않음)", 80)), ("요청", f"{len(entries):,}개"), ("서로 다른 곳", f"{len(set(map(host_of, entries))):,}곳"), ("가릴 값", f"{len(groups):,}개"), ("뺄 그림과 파일의 본문", f"{work.dropped:,}개")]
    return Looked(facts, sorted(out, key=lambda f: SEVERITY_ORDER.index(f.severity)), rows, notes)


def urgent(hit):
    """표의 차례: 급한 종류부터."""
    dull = hit.kind == "COOKIE" and (bool(TRACK.search(hit.name)) or not SESSION.search(hit.name))
    return {"PASSWORD": 0, "KEY": 1, "TOKEN": 2, "COOKIE": 3}.get(hit.kind, 4), dull, hit.entry


def made_jwt(seed, until, mail="mina@mail.example"):
    parts = [base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=") for p in ({"alg": "HS256", "typ": "JWT"}, {"sub": "8841", "email": mail, "exp": until})]
    return ".".join([*parts, letters(43, seed)])


def entry(at, method, url, headers=(), posted=None, status=200, back=(), body="", mime="application/json"):
    """HAR의 요청 하나."""
    kind, sent = posted or ("", "")
    return {"startedDateTime": at, "time": 40, "request": {"method": method, "url": url, "httpVersion": "h2", "headers": [{"name": n, "value": v} for n, v in headers], "queryString": [], "cookies": [], **({"postData": {"mimeType": kind, "text": sent}} if posted else {})},
            "response": {"status": status, "statusText": "", "httpVersion": "h2", "headers": [{"name": n, "value": v} for n, v in back], "cookies": [], "content": {"size": len(body), "mimeType": mime, "text": body}, "redirectURL": ""}, "cache": {}, "timings": {}}


def har_text(entries, maker="WebInspector"):
    return json.dumps({"log": {"version": "1.2", "creator": {"name": maker, "version": "537.36"}, "pages": [], "entries": entries}}, ensure_ascii=False, indent=1)


def sample_har(trimmed=False) -> str:
    """부를 때 지어내는 책방의 기록. trimmed는 크롬이 '정리한' 모양: 쿠키와 Authorization만 없다."""
    session, key, now = letters(32, 71), letters(40, 72), int(datetime.now(timezone.utc).timestamp())
    jwt, site, at = made_jwt(73, now + 86400 * 14), "https://bookshop.example", "2026-12-20T10:0{}:00.000+09:00"
    login = [("cookie", f"_ga=GA1.1.{letters(9, 74)}; sessionid={session}")]
    rows = [
        entry(at.format(1), "POST", site + "/login", [], ("application/x-www-form-urlencoded", f"id=mina&password={'spring' + '-rain-88'}"), 302, [("location", "/"), ("set-cookie", f"sessionid={session}; Path=/; HttpOnly; Secure")], "", "text/html"),
        entry(at.format(2), "POST", site + "/api/token", login, ("application/json", "{}"), 200, [], json.dumps({"access_token": jwt, "refresh_token": letters(48, 75), "expires_in": 1209600})),
        entry(at.format(3), "GET", site + "/api/orders?page=2", [*login, ("authorization", "Bearer " + jwt), ("x-api-key", key)], None, 500, [], json.dumps({"error": "주문을 불러오지 못했습니다", "buyer": {"email": "mina@mail.example", "phone": "010-0000-1234"}}, ensure_ascii=False)),
        entry(at.format(4), "GET", site + "/receipt/download?file=1182&token=" + letters(32, 76), login, None, 200, [], "", "application/pdf"),
    ]
    if trimmed:
        for row in rows:
            row["request"]["headers"] = [h for h in row["request"]["headers"] if h["name"] not in ("cookie", "authorization")]
            row["response"]["headers"] = [h for h in row["response"]["headers"] if h["name"] != "set-cookie"]
    return har_text(rows)


def register(app):
    @app.route("/tools/har", methods=["GET", "POST"])
    def har_tool():
        looked, error, text = None, None, ""
        if request.method == "POST":
            sample, make = request.form.get("sample", ""), request.form.get("make", "")
            text = sample_har(sample == "trimmed") if sample else sent_text()
            try:
                if make:
                    done, _work = clean_har(text, bodies=make != "short")
                    return Response(done, content_type="application/json; charset=utf-8", headers={"Content-Disposition": "attachment; filename=cleaned.har"})
                looked = look_har(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("har_tool.html", looked=looked, error=error)
