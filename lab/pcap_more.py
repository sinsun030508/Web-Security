"""패킷 자동 분석: 한 번만 되어야 하는 요청을 겹쳐 보내기, 파일처럼 꾸민 주소, 한 요청에 담은 여러 시도, 재설정 링크 바꾸기."""

import re
from collections import Counter, defaultdict

from lab.pcap_base import AI_ORDER, AI_ORDER_HELP, VERDICTS, clean, show

SAME_COUNT = 5  # 1초 안에 같은 기능을 부른 횟수
ALIAS_COUNT = 5  # 요청 하나에서 같은 기능을 부른 횟수
FILE_END = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|webp|avif)$", re.I)
ONCE = re.compile(r"redeem|coupon|gift|points?\b|withdraw|transfer|refund|checkout|payment|/pay\b|vote|claim|reward|cash", re.I)
CALL = re.compile(r"\b[A-Za-z_]\w{0,60}\s{0,5}:\s{0,5}([A-Za-z_]\w{0,60})\s{0,5}\(")
GUESS = re.compile(r"login|sign_?in|auth|verify|otp|pin|code|password|reset|coupon|redeem|vote", re.I)
RESET = re.compile(r"forgot|reset|recover|find[-_]?(?:pw|password)|password", re.I)
KEEP_OUT = re.compile(r"no-store|private", re.I)


LDAP_GUESS = re.compile(r"\(([\w-]{1,40})=([^()*]{0,100})\*")  # (사번=40*
SQL_GUESS = re.compile(r"\b(?:substr|substring|mid|ascii|unicode|ord|length)\s{0,5}\(", re.I)
LETTERS = 10  # 한 글자씩 맞히려고 되풀이한 횟수


def find_more(messages, out):
    _race(messages, out)
    _letters(messages, out)
    for m in messages:
        common = {"where": f"{m.client} → {m.method} {m.host}{clean(m.path)}", "actor": m.client, "filter": f"frame.number == {m.no}"}
        _disguised(m, out, common)
        _many_in_one(m, out, common)
        _reset_host(m, out, common)
        _ai_order(m, out, common)


def _race(messages, out):
    groups = defaultdict(list)
    for m in messages:
        if m.method == "POST" and ONCE.search(m.path):
            groups[m.client, m.server, m.host, m.path].append(m)
    for (client, server, host, path), rows in groups.items():
        rows.sort(key=lambda m: m.ts)
        start, close = 0, {}
        for i, m in enumerate(rows):
            while m.ts - rows[start].ts > 1:
                start += 1
            if i - start + 1 >= SAME_COUNT:
                for near in rows[max(start, i - SAME_COUNT + 1):i + 1]:
                    close[near.no] = near
        passed = sum(200 <= m.status < 400 for m in close.values())
        if passed < 2:
            continue
        for m in close.values():
            out.add(("race", client, server, host, path), m.no, f"응답 {m.status or '없음'}", severity="중간", title="같은 순간에 같은 기능을 여러 번 부름",
                    where=f"{client} → POST {host}{clean(path)}", actor=client, verdict=VERDICTS[1], deep="race",
                    why=f"1초 안에 {SAME_COUNT}번 넘게 겹쳐 보냈고, {passed}번이 오류 없이 끝났습니다. 한 번만 되어야 하는 쿠폰, 출금, 투표가 여러 번 된 것일 수 있습니다.",
                    fix="그 시각의 장부에서 같은 사람의 줄이 겹치는지 보고, 확인과 바꾸기를 SQL 한 문장으로 합칩니다.",
                    filter=f"frame.number == {m.no}",
                    bad="if not coupon.used:\n    coupon.used = True\n    give_points(user)",
                    good='cur = db.execute("UPDATE coupons SET used = 1 WHERE code = ? AND used = 0", (code,))\nif cur.rowcount == 1:\n    give_points(user)')


def _letters(messages, out):
    """값의 앞부분을 조금씩 바꿔 가며 응답이 달라지는지 보는 요청."""
    groups = defaultdict(list)
    for m in messages:
        for name, value in m.params[:20]:
            if ")(" in value[:2000] and (guess := LDAP_GUESS.search(value[:2000])):
                groups["ldap", m.client, m.server, m.path, guess[1]].append(m)
            elif SQL_GUESS.search(value[:2000]) and re.search(r"\b(?:and|or|select|case|if)\b", value[:2000], re.I):
                groups["blind", m.client, m.server, m.path, name].append(m)
    for (deep, client, server, path, asked), rows in groups.items():
        kinds = {(m.status, len(m.reply_body)) for m in rows if m.status}
        if len(rows) < LETTERS or len(kinds) < 2:
            continue
        for m in rows:
            out.add(("letters", deep, client, server, path, asked), m.no, f"응답 {m.status or '없음'}, {len(m.reply_body)}바이트", severity="높음", title="응답이 달라지는 것만 보고 한 글자씩 알아냄",
                    where=f"{client} → {m.method} {m.host}{clean(path)}의 {clean(asked, 40)}", actor=client, verdict=VERDICTS[1], deep=deep, filter=f"frame.number == {m.no}",
                    why=f"값의 앞부분을 조금씩 바꿔 {len(rows)}번 물었고, 응답이 {len(kinds)}가지로 갈렸습니다. 화면에 값이 나오지 않아도 맞았는지 틀렸는지는 알 수 있어, 비밀번호나 사번이 통째로 새어 나갑니다.",
                    fix="LDAP 검색식은 값을 이스케이프하고, SQL은 자리표시(`?`)로 값을 넘깁니다. 새어 나간 값이 비밀번호나 본인 확인에 쓰인다면 바꿉니다.",
                    bad='f"(uid={name})"' if deep == "ldap" else "query(f\"SELECT id FROM users WHERE id = '{user_id}'\")",
                    good='f"(uid={escape_filter_chars(name)})"' if deep == "ldap" else 'query("SELECT id FROM users WHERE id = ?", (user_id,))')


def _disguised(m, out, common):
    """그림이나 스타일 파일처럼 생긴 주소에 로그인한 사람의 화면으로 답했는지 본다."""
    asked, reply = dict(m.headers), dict(m.reply_headers)
    if not (m.method == "GET" and m.status == 200 and FILE_END.search(m.path) and "cookie" in asked
            and "text/html" in asked.get("accept", "").lower() and "text/html" in reply.get("content-type", "").lower()):
        return
    # 저장된 것을 다시 꺼내 줬다면, 저장하지 말라는 말이 있어도 소용이 없었던 것이다
    kept = any("hit" in reply.get(name, "").lower() for name in ("x-cache", "cf-cache-status", "x-cache-status"))
    if KEEP_OUT.search(reply.get("cache-control", "")) and not kept:
        return
    out.add(("stored", m.server, m.host, m.path), m.no, "파일 이름으로 끝나는 주소에 HTML로 답함" + (", 저장해 둔 것을 꺼내 줌" if kept else ""),
            severity="높음" if kept else "중간", title="파일처럼 꾸민 주소로 회원의 화면을 엶",
            why="끝은 파일 이름인데 로그인 쿠키를 받고 웹 페이지로 답했습니다. 중간의 서버가 이 화면을 파일로 여겨 저장하면, 로그인하지 않은 사람도 볼 수 있습니다.",
            fix="앱이 모르는 주소에 404로 답하게 하고, 캐시는 파일만 있는 폴더에만 켭니다.", deep="cachetrick", verdict=VERDICTS[1],
            bad='@app.get("/account/<path:rest>")', good='@app.get("/account")\n# 응답에 Cache-Control: private, no-store', **common)


def _many_in_one(m, out, common):
    """GraphQL은 요청 하나에 같은 기능을 별명만 바꿔 여러 번 적을 수 있어, 요청 수로 세는 제한을 피한다."""
    calls = Counter()
    for name, value in m.params:
        if name.lower().endswith("query") and "(" in value:
            calls.update(CALL.findall(value[:200_000]))
    name, count = next(((n, c) for n, c in calls.most_common() if GUESS.search(n)), ("", 0))
    if count < ALIAS_COUNT:
        return
    out.add(("alias", m.client, m.server, m.path, name), m.no, f"요청 하나에 {clean(name)} {count}번", severity="높음",
            title="요청 하나에 여러 번의 시도를 담음(GraphQL)",
            why="같은 기능을 별명만 바꿔 한 요청에 여러 번 적었습니다. 요청 수로 세는 횟수 제한에 걸리지 않고 비밀번호나 인증 번호를 맞혀 볼 수 있습니다.",
            fix="별명과 묶음 요청의 수를 제한하고, 시도 횟수는 요청이 아니라 계정마다 셉니다.", deep="brute", verdict=_verdict(m),
            bad="limiter.limit('5/minute')(graphql_view)", good="def resolve_login(_, info, user, password):\n    if too_many_failures(user):\n        raise TooManyTries()", **common)


def _ai_order(m, out, common):
    for name, value in m.params:
        if AI_ORDER.search(value[:5000]):
            out.add(("aiorder", m.client, m.server, m.path, name), m.no, f"{clean(name)} = {show(name, value)}", severity="중간", title=AI_ORDER_HELP["title"], why=AI_ORDER_HELP["why"], fix=AI_ORDER_HELP["fix"],
                    deep=AI_ORDER_HELP["deep"], verdict=_verdict(m), bad="db.execute(answer)  # 모델이 적은 SQL", good='choice = Filter.model_validate_json(answer)\ndb.execute("SELECT name FROM products WHERE price < ?", (choice.price,))', **common)


def _reset_host(m, out, common):
    """비밀번호 재설정 요청에 다른 사이트의 이름을 끼워 넣었는지 본다."""
    if m.method != "POST" or not RESET.search(m.path):
        return
    own = _bare(m.host)
    if "." not in own or re.fullmatch(r"[\d.]+", own):  # 앞단 서버가 안쪽 서버에 진짜 이름을 전해 주는 모양
        return
    for key, value in m.headers:
        other = _bare(value) if key in ("x-forwarded-host", "x-host", "x-original-host", "x-forwarded-server") else ""
        if not other or other == own or other.endswith("." + own) or own.endswith("." + other):
            continue
        out.add(("resethost", m.client, m.server, m.path), m.no, f"{key}: {clean(other, 100)}", severity="높음",
                title="재설정 링크의 주소를 바꾸려는 요청",
                why="서버가 이 헤더로 링크를 만들면, 회원이 받는 메일의 재설정 링크가 다른 사이트로 이어져 토큰이 새어 나갑니다.",
                fix="메일에 넣는 주소는 설정에 적어 둔 값으로만 만들고, 이 헤더는 내 앞단 서버가 붙인 것만 믿습니다.", deep="hostreset", verdict=_verdict(m),
                bad='link = f"https://{request.headers[\'X-Forwarded-Host\']}/reset?token={token}"',
                good='link = f"{SITE_URL}/reset?token={token}"', **common)


def _bare(host):
    return re.sub(r":\d{1,5}$", "", host.partition(",")[0].strip().lower())


def _verdict(m):
    return VERDICTS[2] if m.status in (400, 403, 406, 429) else VERDICTS[1]
