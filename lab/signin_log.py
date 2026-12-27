"""회사 계정의 로그인 기록 살펴보기: Microsoft Entra, Okta, 구글 워크스페이스가 남긴 기록에서 뺏긴 계정의 흔적을 찾는다.

기록의 모양은 각 회사의 문서와 공개된 연구용 기록으로 확인했다(2026-12-27). 메일 주소는 앞의 이름만 보여 주고, 기록은 저장하지 않는다.
주소로 짐작한 위치는 틀릴 때가 있어, 위치만 보고 뺏겼다고 말하지 않는다.
"""

import csv
import io
import ipaddress
import json
import math
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import Response, render_template, request

from lab.cloud_log import part, table, word
from lab.log_check import line_list, unpack
from lab.login_log import Event as Login
from lab.login_log import Reader, find_guessing
from lab.pcap_base import Findings, clean

MAX_TEXT, MAX_EVENTS = 20_000_000, 100_000
SOON, REFUSALS, PUSHES = 1800, 3, 6  # 반 시간 안에 이만큼 거절하거나, 이만큼 물으면 알린다
FAR, SPEED = 500, 900  # km, km/h. 비행기보다 빠르게 옮겨 갔는지 본다
OLD_WAYS = re.compile(r"(?:Exchange ActiveSync|IMAP4?|POP3?|(?:Authenticated )?SMTP|MAPI(?: Over HTTP)?|Other clients.*|Exchange Web Services|Autodiscover|Outlook Anywhere.*|Offline Address Book|Outlook Service|Reporting Web Services|Exchange Online PowerShell)", re.I)
WRONG = {"50126", "50034", "50053", "50056"}
STOPPED = {"50055", "50144", "50072", "50074", "50076", "50079", "50097", "50158", "53000", "53001", "53003", "530032", "500121"}  # 비밀번호는 맞았고 그다음에서 멈춤
WAITING = {"50140", "50199", "65001", "65004"}  # 로그인은 끝났고 다른 것을 묻는 중
TOUCHY = re.compile(r"\b(?:Mail\.|Mailbox|Files\.|Sites\.|Directory\.|Contacts\.|Chat\.|Notes\.|RoleManagement|AppRoleAssignment|full_access|EWS\.|IMAP\.|SMTP\.)|auth/(?:gmail|drive(?!\.file\b)|admin|cloud-platform|contacts|calendar)|//mail\.google\.com", re.I)
POWERS = re.compile(r"Global Administrator|Company Administrator|Privileged|Security Administrator|User Administrator|Exchange Administrator|Application Administrator|SUPER_?ADMIN|\badmin", re.I)
ADVICE = "2단계 인증은 패스키나 보안 열쇠처럼 속기 어려운 것으로 겁니다."
TAKEN = "본인에게 전화처럼 다른 길로 묻습니다. 아니라면 로그인을 모두 끊고(세션과 토큰 취소) 비밀번호를 바꾼 뒤, 그사이에 더한 인증 수단, 메일 전달 규칙, 권한을 준 앱을 지웁니다."
MAKERS = {"entra": "Microsoft Entra", "okta": "Okta", "google": "구글 워크스페이스"}


@dataclass
class Event:
    no: int
    ts: float
    at: str
    maker: str
    kind: str  # ok, token, fail, stopped, refused, asked, passed, consent, device, change
    who: str
    ip: str = ""
    app: str = ""
    way: str = ""  # 옛 방식의 이름, code(기기 코드), ropc
    city: str = ""
    land: str = ""
    spot: tuple = ()
    note: str = ""
    level: str = ""
    known: bool = True


@dataclass
class Looked:
    name: str
    total: int
    period: str
    findings: list
    people: list  # (이름, 들어온 수, 틀린 수, 거절한 수, 나라들)
    counts: list
    notes: list = field(default_factory=list)
    skipped: int = 0
    truncated: bool = False
    events: list = field(default_factory=list, repr=False)
    dated: bool = True
    place: str = "회사 계정"


# ---- 읽기 ----

def items(text):
    """배열 하나, 줄마다 하나, 이어 붙인 JSON을 모두 읽는다."""
    decoder, at = json.JSONDecoder(), 0
    while at < len(text):
        if text[at] in " \t\r\n,":
            at = re.compile(r"[ \t\r\n,]+").match(text, at).end()
            continue
        try:
            found, at = decoder.raw_decode(text, at)
        except (ValueError, RecursionError):
            at = text.find("\n", at) + 1 or len(text)
            yield None
            continue
        rows = found if isinstance(found, list) else next((found[n] for n in ("value", "items", "records") if isinstance(part(found, n), list)), [found])
        yield from rows


def cells(value):
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def person(value):
    """메일 주소는 앞의 이름만."""
    return clean(re.split(r"@", value.strip(), maxsplit=1)[0], 64).lower() or "알 수 없음"


def address(value):
    try:
        found = ipaddress.ip_address(value.strip())
    except ValueError:
        return ""
    return str(getattr(found, "ipv4_mapped", None) or found)


def spot_of(place, lat, lon):
    a, b = part(place, lat), part(place, lon)
    return (float(a), float(b)) if all(isinstance(v, (int, float)) and abs(v) <= 180 for v in (a, b)) and (a or b) else ()


def event(no, at, maker, kind, who, ip="", **more):
    if not at[:1].isdecimal():
        raise ValueError("시각이 없음")
    ts = Reader().time(at)
    return Event(no, ts, datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), maker, kind, person(who), address(ip), **more)


def signed(no, at, who, ip, code, detail, app, client, protocol, quiet, city, land, spot):
    """Entra의 로그인 한 줄. 번호의 뜻은 Microsoft의 오류 번호 문서를 따랐다."""
    if quiet:
        kind = "token" if code == "0" else ""
    else:
        kind = "ok" if code == "0" or code in WAITING else "fail" if code in WRONG else "refused" if code == "500121" else "stopped" if code in STOPPED else ""
    way = "code" if re.search("deviceCode", protocol, re.I) else "ropc" if protocol.lower() == "ropc" else client if OLD_WAYS.fullmatch(client) else ""
    if not kind:
        return None
    return event(no, at, "entra", kind, who, ip, app=clean(app, 60), way=clean(way, 60), city=clean(city, 40), land=clean(land, 40), spot=spot, note=clean(detail, 90) if kind in ("refused", "stopped") else "", known=code != "50034")


def read_entra(no, item):
    p = table(part(item, "properties")) or item
    if "userPrincipalName" in p or "SignInLogs" in word(item, "category"):
        if word(item, "category") in ("ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs"):
            return None
        quiet = word(item, "category").startswith("NonInteractive") or part(p, "isInteractive") is False
        way = word(p, "authenticationProtocol")
        if way in ("", "none") and not quiet and word(p, "originalTransferMethod").startswith("deviceCode"):
            way = "deviceCode"
        place = part(p, "location")
        return signed(no, word(p, "createdDateTime") or word(item, "time"), word(p, "userPrincipalName"), word(p, "ipAddress"), word(p, "status", "errorCode"), word(p, "status", "additionalDetails"), word(p, "appDisplayName"),
                      word(p, "clientAppUsed"), way, quiet, word(place, "city"), word(place, "countryOrRegion"), spot_of(part(place, "geoCoordinates"), "latitude", "longitude"))
    name = (word(p, "activityDisplayName") if "activityDisplayName" in p else word(item, "operationName")).strip()
    who, ip = word(p, "initiatedBy", "user", "userPrincipalName") or word(p, "initiatedBy", "app", "displayName") or "프로그램", word(p, "initiatedBy", "user", "ipAddress")
    if not name or word(p, "result") not in ("", "success"):
        return None
    targets = cells(part(p, "targetResources"))
    changed = {word(row, "displayName"): word(row, "newValue").strip('"') for t in targets for row in cells(part(t, "modifiedProperties"))}
    owner = next((person(word(t, "userPrincipalName")) for t in targets if word(t, "userPrincipalName")), "")
    thing = clean(next((word(t, "displayName") for t in targets if word(t, "displayName")), ""), 60)
    given = {"no": no, "at": word(p, "activityDateTime") or word(item, "time"), "maker": "entra", "who": who, "ip": ip}
    if name == "Consent to application":
        scope = re.search(r"Scope: ([^,\]]{0,2000})", changed.get("ConsentAction.Permissions", ""))
        everyone = changed.get("ConsentContext.OnBehalfOfAll", "").lower() == "true"
        return event(**given, kind="consent", app=thing, note=clean(scope[1] if scope else "", 300), level="높음" if everyone else "중간" if scope and TOUCHY.search(scope[1]) else "낮음", way="모두" if everyone else "")
    if name.startswith("User registered"):
        return event(**given, kind="device", note="새 인증 수단을 등록함")
    if name == "Register device":
        return event(**given, kind="device", note="새 기기를 등록함")
    if name == "Disable Strong Authentication":
        return event(**given, kind="change", level="높음", app="2단계 인증을 끔", note=f"대상 {owner or '알 수 없음'}")
    if name == "Create Temporary Access Pass method for user":
        return event(**given, kind="change", level="중간", app="다른 계정에 들어가는 임시 암호를 만듦", note=f"대상 {owner or '알 수 없음'}")
    if re.match(r"Add (?:eligible )?member to role(?! requested)", name):
        role = clean(changed.get("Role.DisplayName") or next((word(t, "displayName") for t in targets if word(t, "type") == "Role"), ""), 60)
        return event(**given, kind="change", level="높음" if re.match("Global|Company|Privileged", role) else "중간" if POWERS.search(role) else "낮음", app="관리자 역할을 줌", note=f"대상 {owner or thing or '알 수 없음'}, 역할 {role or '적혀 있지 않음'}")
    if word(item, "operationName") == "Set domain authentication" or name == "Set domain authentication":
        return event(**given, kind="change", level="높음", app="로그인을 맡기는 곳을 바꿈", note=f"도메인 {thing}")
    if "Certificates and secrets management" in name or name == "Add service principal credentials":
        return event(**given, kind="change", level="중간", app="앱에 새 열쇠를 더함", note=f"앱 {thing}")
    return None


OKTA = {"user.mfa.factor.deactivate": ("중간", "2단계 인증을 끔"), "user.mfa.factor.reset_all": ("중간", "2단계 인증을 끔"), "system.api_token.create": ("중간", "관리자의 API 토큰을 만듦"), "user.account.privilege.grant": ("중간", "관리자 역할을 줌"),
        "group.privilege.grant": ("중간", "관리자 역할을 줌"), "system.idp.lifecycle.create": ("높음", "로그인을 맡기는 곳을 바꿈"), "system.idp.lifecycle.activate": ("높음", "로그인을 맡기는 곳을 바꿈"), "user.account.report_suspicious_activity_by_enduser": ("높음", "본인이 한 적 없는 일이라고 알림"),
        "security.threat.detected": ("낮음", "로그인 서비스가 수상하다고 봄")}


def read_okta(no, item):
    name, result, reason = word(item, "eventType"), word(item, "outcome", "result"), word(item, "outcome", "reason")
    place = part(item, "client", "geographicalContext")
    debug = table(part(item, "debugContext", "debugData"))
    owner = next((person(word(t, "alternateId")) for t in cells(part(item, "target")) if word(t, "type") == "User"), "")
    given = {"no": no, "at": word(item, "published"), "maker": "okta", "who": word(item, "actor", "alternateId"), "ip": word(item, "client", "ipAddress"), "city": clean(word(place, "city"), 40), "land": clean(word(place, "country"), 40),
             "spot": spot_of(part(place, "geolocation"), "lat", "lon")}
    pushed = "PUSH" in word(debug, "factor").upper() or "pushOnlyResponseType" in debug
    if name in ("user.session.start", "user.authentication.auth_via_mfa") and result == "FAILURE":
        if name.endswith("start") or not pushed and not word(debug, "factor"):
            return event(**given, kind="fail" if name.endswith("start") else "refused", note="" if name.endswith("start") else clean(reason, 60))
        return event(**given, kind="refused", note="알림을 거절함" if "DENY" in word(debug, "pushOnlyResponseType") else "2단계 인증이 틀리거나 거절됨")
    if name == "user.mfa.okta_verify.deny_push":
        return event(**given, kind="refused", note="알림을 거절함")
    if name == "system.push.send_factor_verify_push":
        return event(**{**given, "who": owner or given["who"]}, kind="asked")
    if result not in ("SUCCESS", "ALLOW", "DENY"):
        return None
    if name == "user.session.start":
        return event(**given, kind="ok")
    if name == "user.authentication.auth_via_mfa":
        return event(**given, kind="passed")
    if name in ("user.mfa.factor.activate", "device.enrollment.create"):
        return event(**{**given, "who": owner or given["who"]}, kind="device", note="새 인증 수단을 등록함" if "factor" in name else "새 기기를 등록함")
    if name in OKTA:
        level, title = OKTA[name]
        return event(**given, kind="change", level=level, app=title, note=f"대상 {owner}" if owner else clean(reason, 60))
    return None


GOOGLE = {"2sv_disable": ("중간", "2단계 인증을 끔"), "titanium_unenroll": ("중간", "2단계 인증을 끔"), "UNENROLL_USER_FROM_STRONG_AUTH": ("높음", "2단계 인증을 끔"), "gov_attack_warning": ("높음", "로그인 서비스가 표적이 되었다고 알림"),
          "account_disabled_password_leak": ("높음", "비밀번호가 새어 계정이 잠김"), "account_disabled_hijacked": ("높음", "뺏긴 것으로 보여 계정이 잠김"), "suspicious_login": ("중간", "로그인 서비스가 수상한 로그인을 막음"),
          "suspicious_login_less_secure_app": ("중간", "로그인 서비스가 수상한 로그인을 막음"), "suspicious_programmatic_login": ("중간", "로그인 서비스가 수상한 로그인을 막음"), "email_forwarding_out_of_domain": ("중간", "메일을 회사 밖으로 저절로 넘기게 함"),
          "user_signed_out_due_to_suspicious_session_cookie": ("높음", "훔친 로그인 쿠키로 보여 로그아웃됨"), "ASSIGN_ROLE": ("중간", "관리자 역할을 줌"), "GRANT_ADMIN_PRIVILEGE": ("높음", "관리자 역할을 줌")}


def read_google(no, item):
    out = []
    for row in cells(part(item, "events")) or cells([part(item, "event")]):
        name, given = word(row, "name"), {}
        for p in cells(part(row, "parameters")):
            value = next((p[k] for k in ("value", "boolValue", "multiValue", "intValue") if k in p), "")
            given[word(p, "name")] = " ".join(map(str, value)) if isinstance(value, list) else str(value)
        owner = person(given.get("affected_email_address") or given.get("USER_EMAIL") or word(item, "actor", "email"))
        same = {"no": no, "at": word(item, "id", "time"), "maker": "google", "who": word(item, "actor", "email") or owner, "ip": word(item, "ipAddress"), "land": clean(word(item, "networkInfo", "regionCode"), 10)}
        method, app = given.get("login_challenge_method", ""), clean(given.get("app_name") or given.get("client_id", ""), 60)
        second = set(method.split()) - {"password", "none", "captcha", "recaptcha", "saml"}
        if name == "login_success":
            out.append(event(**same, kind="ok", way="exchange" if given.get("login_type") == "exchange" else ""))
            if given.get("is_suspicious", "").lower() == "true":
                out.append(event(**same, kind="change", level="중간", app="로그인 서비스가 수상하다고 봄", note="들어오는 것은 막지 않음"))
        elif name == "login_failure":
            out.append(event(**same, kind="refused" if second else "fail", note=f"2단계 인증에서 멈춤({clean(' '.join(sorted(second)), 60)})" if second else ""))
        elif name == "login_challenge" and second and "Failed" in given.get("login_challenge_status", ""):
            out.append(event(**same, kind="refused", note="2단계 인증이 틀리거나 거절됨"))
        elif name == "2sv_enroll" or name == "passkey_enrolled":
            out.append(event(**same, kind="device", note="새 인증 수단을 등록함"))
        elif name == "authorize" and TOUCHY.search(given.get("scope", "")):
            out.append(event(**same, kind="consent", app=app, note=clean(given["scope"], 300), level="중간"))
        elif name in GOOGLE:
            level, title = GOOGLE[name]
            out.append(event(**{**same, "who": given.get("affected_email_address") or same["who"]}, kind="change", level=level, app=title, note=f"대상 {owner}" if name.isupper() else ""))
    return out


def read_item(no, item):
    if not isinstance(item, dict):
        raise ValueError
    if "eventType" in item and "published" in item:
        return read_okta(no, item)
    if isinstance(part(item, "id"), dict) and word(item, "id", "applicationName"):
        return read_google(no, item)
    if any(name in item for name in ("userPrincipalName", "activityDisplayName")) or word(item, "category").endswith(("SignInLogs", "AuditLogs")):
        return read_entra(no, item)
    raise ValueError


HEAD = re.compile(r'\ufeff?"?Date \(UTC\)"?,(?=[^\n]{0,3000}\bSign-in error code\b)(?=[^\n]{0,3000}\bUsername\b)')


def read_csv(text):
    """Entra 관리 화면에서 내려받은 CSV. 화면의 언어가 영어일 때의 머리글만 안다."""
    for no, row in enumerate(csv.DictReader(io.StringIO(text.lstrip("\ufeff"))), 2):
        row = {k: v or "" for k, v in row.items() if isinstance(k, str) and isinstance(v, (str, type(None)))}
        place = [p.strip() for p in row.get("Location", "").split(",")]
        try:
            yield no, signed(no, row.get("Date (UTC)", ""), row.get("Username", ""), row.get("IP address", ""), "0" if row.get("Status") == "Success" else row.get("Sign-in error code", ""), row.get("Multifactor authentication result", ""), row.get("Application", ""),
                             row.get("Client app", ""), re.sub(r"\s", "", row.get("Authentication Protocol", "")), False, place[0], place[-1], ())
        except ValueError:
            yield no, None


# ---- 찾기 ----

def tell(out, key, e, level, title, why, fix, proof, deep="twofa"):
    where = " · ".join(v for v in (MAKERS[e.maker], f"계정 {e.who}") if v)
    out.add(key, e.no, f"{e.at} {proof}", severity=level, title=title, where=where, why=why, fix=fix, filter="", deep=deep, actor=e.ip)


def place_of(e):
    return " ".join(v for v in (e.land, e.city) if v) or "위치 모름"


def find_tired(events, out):
    """2단계 인증을 거듭 거절하거나, 물음이 쏟아진 계정. 그 끝에 승인했으면 뺏긴 것으로 본다."""
    taken, rows = set(), defaultdict(list)
    for e in events:
        if e.kind in ("refused", "asked", "passed", "ok"):
            rows[e.who].append(e)
    for who, mine in rows.items():
        no, asked = deque(), deque()
        for e in mine:
            for pile in (no, asked):
                while pile and e.ts - pile[0].ts > SOON:
                    pile.popleft()
            if e.kind == "refused":
                no.append(e)
            elif e.kind == "asked":
                asked.append(e)
            loud = len(no) >= REFUSALS or len(asked) >= PUSHES
            if not loud:
                continue
            if e.kind in ("passed", "ok") and no:
                taken.add(who)
                tell(out, ("tired-ok", who), e, "높음", "거절하던 2단계 인증을 끝내 승인함", f"반 시간 안에 {len(no)}번 거절하거나 놓친 뒤에 들어왔습니다. 비밀번호를 아는 사람이 알림을 거듭 보내면, 지치거나 잘못 눌러 승인하게 됩니다. 본인이 숫자를 거듭 틀린 것일 수도 있습니다.",
                     TAKEN + " 화면의 숫자를 휴대전화에 직접 적는 방식으로 바꾸고, 한 계정에 보내는 알림의 수를 묶습니다.", f"{place_of(e)}에서 들어옴")
                no.clear()
                asked.clear()
            elif e.kind in ("refused", "asked"):
                many = f"2단계 인증을 {len(no)}번 거절하거나 놓쳤습니다." if len(no) >= REFUSALS else f"승인 알림이 {len(asked)}번 갔습니다."
                tell(out, ("tired", who), e, "중간", "2단계 인증을 거듭 물음", f"반 시간 안에 {many} 2단계 인증까지 갔다면 비밀번호는 이미 맞은 것입니다. 본인이 한 일이 아니라면 비밀번호가 새었습니다.",
                     "본인에게 묻고, 아니라면 승인하지 말라고 알린 뒤 비밀번호를 바꿉니다.", e.note or "승인 알림을 보냄")
    return taken


def km(a, b):
    la, lo, lb, lp = map(math.radians, (*a, *b))
    return 12742 * math.asin(min(1, math.sqrt(math.sin((lb - la) / 2) ** 2 + math.cos(la) * math.cos(lb) * math.sin((lp - lo) / 2) ** 2)))


def find_far(events, out):
    last, taken = {}, set()
    for e in events:
        if e.kind not in ("ok", "token") or not e.ip:  # 휴대전화로 승인한 자리는 통신사의 위치로 나와 보지 않는다
            continue
        before = last.get(e.who)
        last[e.who] = e
        if not before or before.ip == e.ip:
            continue
        hours = max((e.ts - before.ts) / 3600, 1 / 60)
        far = km(before.spot, e.spot) if before.spot and e.spot else 0
        if far > FAR and far / hours > SPEED:
            gap = f"{far:,.0f}km"
        elif not far and before.land and e.land and before.land != e.land and hours < 2:
            gap = "다른 나라"
        else:
            continue
        taken.add(e.who)
        minutes = round((e.ts - before.ts) / 60)
        tell(out, ("far", e.who), e, "중간", "몸이 옮겨 갈 수 없는 두 곳에서 씀", "비행기보다 빠르게 옮겨 갔습니다. VPN을 켰거나 회사의 앱이 다른 나라의 서버에서 부른 것일 수 있고, 로그인 쿠키나 비밀번호를 가진 다른 사람일 수도 있습니다. 주소로 짐작한 위치는 틀릴 때가 있습니다.",
             "본인에게 그 시각에 VPN을 썼는지 묻습니다. 아니라면 " + TAKEN.partition("아니라면 ")[2], f"{place_of(before)} → {place_of(e)}, {f'{minutes}분 사이' if minutes else '1분 안'}, {gap}", "fixation")
    return taken


def find_ways(events, out):
    for e in events:
        if e.kind not in ("ok", "stopped") or not e.way:
            continue
        if e.way == "code":
            if e.kind == "ok":
                tell(out, ("code", e.who), e, "중간", "기기 코드로 로그인함", "TV나 명령줄처럼 글자를 치기 어려운 기기를 위한 방법입니다. 공격자가 먼저 코드를 받아 \"이 코드를 넣어 주세요\"라고 보내면, 본인이 진짜 화면에서 2단계 인증까지 마쳐 공격자의 기기를 들여보냅니다.",
                     "본인이 그 시각에 명령줄 도구를 썼는지 묻습니다. 아니라면 " + TAKEN.partition("아니라면 ")[2] + " 쓰는 사람이 없으면 조건부 액세스에서 기기 코드 흐름을 막습니다.", f"앱 {e.app or '적혀 있지 않음'}, {place_of(e)}", "oauth")
        elif e.way == "ropc":
            tell(out, ("ropc", e.who), e, "중간" if e.kind == "ok" else "낮음", "앱이 비밀번호를 직접 받아 로그인함", "로그인 화면을 거치지 않고 앱이 아이디와 비밀번호를 보내는 옛 방식입니다. 새어 나간 비밀번호를 시험하는 도구도 이 방식을 씁니다." + ("" if e.kind == "ok" else " 비밀번호는 맞았지만 그다음 확인에서 멈췄습니다."),
                 "이 방식을 쓰는 프로그램이 있는지 찾아 바꾸고, 없으면 막습니다.", f"앱 {e.app or '적혀 있지 않음'}", "brute")
        elif e.kind == "ok":
            tell(out, ("old", e.who, e.way), e, "중간", "2단계 인증을 묻지 못하는 옛 방식으로 들어옴", f"`{e.way}`는 비밀번호만 받습니다. 2단계 인증을 켜 두었어도 이 길로는 비밀번호 하나로 들어옵니다.", "옛 인증 방식을 막습니다. 아직 쓰는 프린터나 앱이 있으면 그것부터 새 방식으로 바꿉니다.", place_of(e))


def find_changes(events, taken, out):
    since = {}
    for e in events:
        if e.who in taken and e.kind in ("ok", "token", "passed"):
            since.setdefault(e.who, e.ts)
        late = e.who in since
        if e.kind == "consent" and e.level != "낮음":
            tell(out, ("consent", e.app, e.who), e, "높음" if late else e.level, "앱에 메일이나 파일을 볼 권한을 줌" if e.way != "모두" else "앱에 모든 사람의 권한을 줌", "허락한 앱은 비밀번호를 바꾸고 2단계 인증을 걸어도 계속 읽습니다. 믿을 만한 이름을 붙인 가짜 앱으로 이 허락을 받아 내기도 합니다.",
                 "앱을 만든 곳과 쓰는 까닭을 확인합니다. 모르는 앱이면 허락을 거두고 앱을 지웁니다. 사용자가 스스로 허락할 수 있는 앱을 확인된 곳의 것으로 좁힙니다.", f"앱 {e.app or '이름 없음'}{', 권한 ' + e.note if e.note else ''}", "oauth")
        elif e.kind == "device":
            tell(out, ("device", e.who), e, "높음" if late else "낮음", "뺏긴 뒤에 인증 수단을 더한 것으로 보임" if late else "새 인증 수단이나 기기를 등록함", "공격자는 들어온 뒤 자기 휴대전화를 등록해, 비밀번호가 바뀌어도 다시 들어옵니다." + (" 앞에서 수상한 로그인이 있던 계정입니다." if late else " 새 휴대전화를 산 사람도 하는 일입니다."),
                 "본인이 등록한 것인지 묻고, 아니면 그 수단을 지웁니다.", e.note)
        elif e.kind == "change":
            tell(out, ("change", e.app, e.who), e, "높음" if late and e.level == "중간" else e.level, e.app, "로그인을 지키는 장치가 달라졌습니다. 관리자가 하는 일이기도 하지만, 계정을 뺏은 사람이 다시 들어올 길을 만들 때도 합니다.", "한 사람과 까닭을 확인하고, 모르는 일이면 되돌립니다.", e.note or e.app, "access")


def look_signins(text, name="붙여 넣은 기록"):
    cut, text = len(text) > MAX_TEXT, text[:MAX_TEXT].replace("\0", "")
    events, skipped, total = [], 0, 0
    if HEAD.match(text):
        for _no, e in read_csv(text):
            total += 1
            events += [e] if e else []
            if total >= MAX_EVENTS:
                break
    else:
        for no, item in enumerate(items(text.lstrip("\ufeff")), 1):
            if no > MAX_EVENTS:
                cut = True
                break
            total = no
            try:
                found = read_item(no, item)
            except (ValueError, OverflowError, OSError, RecursionError):
                skipped += 1
                continue
            events += found if isinstance(found, list) else [found] if found else []
    if not events and total > skipped:
        raise ValueError(f"기록 {total - skipped:,}개를 읽었지만 사람의 로그인이나 살펴볼 일이 없습니다. 프로그램끼리의 로그인과 평범한 설정 변경은 보지 않습니다.")
    if not events:
        raise ValueError("회사 계정의 로그인 기록을 찾지 못했습니다. Microsoft Entra의 로그인 기록이나 감사 기록(JSON, 영어 CSV), Okta 시스템 기록(JSON), 구글 워크스페이스 보고서 API의 결과(JSON)를 넣어 주세요.")
    events.sort(key=lambda e: (e.ts, e.no))
    out = Findings()
    logins = [Login(e.no, e.ts, e.at, "fail" if e.kind == "fail" else "ok", e.who, e.ip, "password", known=e.known) for e in events if e.kind in ("fail", "ok", "stopped", "refused") and e.ip]
    halted = {e.no for e in events if e.kind in ("stopped", "refused")}
    taken = {e.who for e in find_guessing(logins, out, "회사 계정", ADVICE) if e.no not in halted}
    for key, item in out.items.items():
        if key[0] == "broken" and item.frames[0] in halted:  # 비밀번호는 맞았지만 들어오지는 못했다
            item.evidence = [row.replace("로그인 성공", "비밀번호 맞음, 다음 확인에서 멈춤") if no in halted else row for no, row in zip(item.frames, item.evidence)]
            if not halted.issuperset(item.frames):
                item.title = "비밀번호를 맞히고 끝내 들어온 것으로 보임"
                continue
            item.title = "비밀번호는 맞았고 다음 확인에서 멈춤"
            item.why = "여러 번 틀리던 주소가 이 계정의 비밀번호를 맞혔습니다. 2단계 인증이나 접속 규칙이 막았지만, 비밀번호는 이미 새었습니다."
            item.fix = "비밀번호를 바꾸고, 같은 비밀번호를 쓰는 다른 곳도 바꿉니다. 이 주소가 옛 방식으로 다시 들어오지 않았는지 봅니다."
    taken |= find_tired(events, out) | find_far(events, out)
    find_ways(events, out)
    find_changes(events, taken, out)
    kinds, people = Counter(e.kind for e in events), defaultdict(lambda: [0, 0, 0, set()])
    for e in events:
        row = people[e.who]
        row[0] += e.kind == "ok"
        row[1] += e.kind == "fail"
        row[2] += e.kind == "refused"
        if e.land:
            row[3].add(e.land)
    table_ = [(who, a, b, c, ", ".join(sorted(lands)[:5])) for who, (a, b, c, lands) in people.items() if a or b or c]
    notes = ["시각은 모두 UTC입니다. 한국 시각은 9시간을 더합니다."]
    if not any(e.land for e in events):
        notes.append("이 기록에는 위치가 없어, 먼 곳에서 들어온 것은 보지 못했습니다.")
    if not any(e.kind in ("consent", "device", "change") for e in events):
        notes.append("들어온 뒤에 한 일(인증 수단, 앱의 권한, 역할)은 이 기록에 없습니다. 감사 기록도 함께 넣어 보세요.")
    return Looked(name, total, f"{events[0].at} ~ {events[-1].at}", out.sorted()[:200], sorted(table_, key=lambda r: -(r[2] + r[3]) * 1000 - r[1])[:30],
                  [("기록", total), ("들어옴", kinds["ok"]), ("비밀번호 틀림", kinds["fail"]), ("2단계 인증에서 멈춤", kinds["refused"])], notes, skipped, cut, events)


MARKS = re.compile(r'"(?:userPrincipalName|activityDisplayName)"\s*:|"category"\s*:\s*"(?:\w{0,30}SignInLogs|AuditLogs)"|"eventType"\s*:\s*"(?:user|system|policy|device|app|security|group)\.[\w.]{3,80}"|"applicationName"\s*:\s*"(?:login|admin|token)"')


def is_signin_log(text):
    head = text[:60_000]
    return bool(HEAD.match(head)) or bool(re.match(r"\ufeff?\s{0,20}[\[{]", head)) and bool(MARKS.search(head)) and any(n in head for n in ("createdDateTime", "activityDateTime", '"published"', "admin#reports#activity", "uniqueQualifier"))


def sample_signins():
    """지어낸 하루. 주소와 이름은 모두 예시용이다."""
    seoul, far = {"city": "Seoul", "countryOrRegion": "KR", "geoCoordinates": {"latitude": 37.57, "longitude": 126.98}}, {"city": "Lagos", "countryOrRegion": "NG", "geoCoordinates": {"latitude": 6.45, "longitude": 3.39}}
    rows = []

    def signin(at, who, ip, place, code=0, detail="", client="Browser", **more):
        rows.append({"createdDateTime": f"2029-02-08T{at}Z", "userPrincipalName": f"{who}@corp.example", "appDisplayName": more.pop("app", "Office 365"), "ipAddress": ip, "clientAppUsed": client, "status": {"errorCode": code, "additionalDetails": detail}, "location": place, "isInteractive": True, **more})

    def audit(at, who, ip, name, targets):
        rows.append({"activityDateTime": f"2029-02-08T{at}Z", "activityDisplayName": name, "result": "success", "initiatedBy": {"user": {"userPrincipalName": f"{who}@corp.example", "ipAddress": ip}}, "targetResources": targets})

    signin("00:02:10", "minji", "198.51.100.7", seoul)
    signin("00:05:41", "seojun", "198.51.100.7", seoul)
    for n, who in enumerate(["ahn", "bae", "cho", "doh", "eun", "gil", "han", "jang", "kang", "lim"]):
        signin(f"01:{10 + n}:00", who, "203.0.113.77", far, 50126)
    signin("01:20:30", "minji", "203.0.113.77", far, 50076)
    for n in range(4):
        signin(f"01:{31 + n * 2}:05", "minji", "203.0.113.77", far, 500121, "MFA denied; user declined the authentication")
    signin("01:39:48", "minji", "203.0.113.77", far)
    audit("01:42:20", "minji", "203.0.113.77", "User registered security info", [{"type": "User", "userPrincipalName": "minji@corp.example"}])
    audit("01:47:02", "minji", "203.0.113.77", "Consent to application", [{"displayName": "Mail Backup Pro", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "ConsentContext.OnBehalfOfAll", "newValue": '"False"'}, {"displayName": "ConsentAction.Permissions", "newValue": '"[] => [[Id: x, ConsentType: Principal, Scope: Mail.Read Mail.Send offline_access, CreatedDateTime: ]]"'}]}])
    signin("02:15:00", "scanner", "198.51.100.7", seoul, client="Authenticated SMTP")
    return json.dumps(rows, ensure_ascii=False, indent=1)


def as_text(looked):
    lines = [f"회사 계정의 로그인 기록 보고서: {looked.name}", looked.period, ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", f"   위치: {f.where}" + (f", 주소 {f.actor}" if f.actor else ""), f"   몇 번째 기록: {line_list(f.frames)}", *(f"   {row}" for row in f.evidence), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    return "\n".join([*lines, *([] if looked.findings else ["수상한 로그인을 찾지 못했습니다. 안전하다는 보증은 아닙니다."]), *looked.notes]).replace("`", "") + "\n"


def register(app):
    @app.route("/logs/signin", methods=["GET", "POST"])
    def signin_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_signins(sample_signins(), "연습용 기록")
                elif upload and upload.filename:
                    looked = look_signins(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    looked = look_signins(request.form["text"])
                else:
                    error = "기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=signin-report.txt"})
        return render_template("signin_log.html", looked=looked, error=error, line_list=line_list)
