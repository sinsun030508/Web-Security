"""앱 연결 화면의 권한을 읽어 그 앱이 내 메일과 파일로 무엇을 할 수 있는지 알려 준다. 어디에도 접속하지 않는다."""

import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.scope_words import COMMON, GITHUB, KAKAO, power, sentence
from lab.sent import sent_text
from lab.ssh_tool import Finding

HEADER = re.compile(r"^[ \t]*(?:<[ \t]*)?x-oauth-scopes[ \t]*:[ \t]*([^\n]*)", re.I | re.M)
RECORD = re.compile(r"\b(?:ConsentType|oauth2PermissionGrants|PrincipalId)\b", re.I)
LISTED = re.compile(r"^[ \t]*Scopes?[ \t]*:[ \t]*([^\n]*(?:\n[ \t]{4,}[^\s:][^\n:]*(?=\n|\Z))*)", re.I | re.M)
ASKED = re.compile(r"https?://[^\s<>\"']{1,3000}[?&]scope=[^\s<>\"']{1,3000}")
SCREEN = re.compile(r"(?:wants?|would like)[^\n]{0,20} access|permissions? requested|this will allow|요청한 권한|(?:액세스|접근)[^\n]{0,20}(?:하려고|요청|허용)|다음(?:을|과 같은) ?(?:할 수|권한)|maintain access to data", re.I)
CUT = re.compile(r"[\s,;\"'\[\](){}<>|=]+")
MAX_GRANTS = 100
# 낱말만 보면 흔한 말이라 다른 증거가 있어야 권한으로 본다
PLAIN = {word for word in (*GITHUB, *COMMON, *KAKAO) if re.fullmatch(r"[a-z]+", word)}


@dataclass
class Grant:
    name: str
    powers: list
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    everyone: bool = False
    verdict: str = ""


@dataclass
class Looked:
    grants: list
    makers: list


def words(text):
    """글에 든 권한 이름. (뜻, 모르는 낱말의 수)"""
    text = unquote(text.replace("+", " ")) if "%" in text or "+" in text else text
    found, unknown = {}, 0
    for word in CUT.split(text[:200_000]):
        word = word.strip("*`-•·").rstrip(".") if not word.startswith(".default") else word
        if not word:
            continue
        one = power(word)
        if one:
            found.setdefault(one.scope, one)
        else:
            unknown += 1
    return list(found.values()), unknown


def screen(text):
    found = {}
    for row in text.split("\n")[:300]:
        if row.strip() and not any(p.scope not in PLAIN for p in words(row)[0]) and not re.search(r"(?:wants?|would like)[^\n]{0,20} access|액세스하려고|접근하려고|permissions requested|요청한 권한", row, re.I) and (one := sentence(row)):
            found.setdefault(one.scope, one)
    return list(found.values())


def records(text):
    """Entra의 허락 기록. (이름, 권한 글, 모두에게 준 것인지)"""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        data = None
    if data is not None:
        items = data.get("value", [data]) if isinstance(data, dict) else data
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict):
                low = {str(k).lower(): v for k, v in item.items()}
                if isinstance(low.get("scope"), str):
                    yield str(low.get("clientid") or ""), low["scope"], str(low.get("consenttype")).lower() == "allprincipals"
        return
    if LISTED.search(text):
        for block in re.split(r"\n[ \t\r]*\n", text):
            if m := LISTED.search(block):
                client = re.search(r"^[ \t]*(?:AppDisplayName|ClientId)[ \t]*:[ \t]*([^\n]{1,80})", block, re.I | re.M)
                scope = re.sub(r"\n[ \t]+", "", m[1]) if len(m[1].split("\n")[0]) > 60 else m[1]
                yield client[1].strip() if client else "", scope, bool(re.search(r"\bAllPrincipals\b", block, re.I))
        return
    for row in text.split("\n"):
        if m := re.match(r"[ \t]*\S+[ \t]+(\S+)[ \t]+(AllPrincipals|Principal)\b(.*)", row, re.I):
            yield m[1], m[3], m[2].lower() == "allprincipals"


def short_id(name):
    name = clean(name, 60).strip()
    return f"앱 {name[:8]}…" if re.fullmatch(r"[0-9a-fA-F-]{30,40}", name) else ""


def look_scope(text):
    text = text.strip()
    if not text:
        raise ValueError("권한 이름이나 허락 화면의 글을 붙여 넣으세요.")
    grants = []

    def put(name, powers, everyone=False, notes=()):
        if powers and len(grants) < MAX_GRANTS:
            grants.append(judge(Grant(name, powers, notes=list(notes), everyone=everyone)))

    if RECORD.search(text):
        for no, (client, scope, everyone) in enumerate(records(text), 1):
            put(f"{no}번째 허락 {short_id(client)}".strip(), words(scope)[0], everyone)
        for grant in grants:
            if grant.findings and grant.findings[0].severity == "높음":
                grant.verdict = "이미 허락되어 있습니다. 모르는 앱이면 지금 끊으세요"
    if not grants and (m := HEADER.search(text)):
        put("이 토큰의 권한", words(m[1])[0], notes=["`X-OAuth-Scopes`는 이 토큰이 **지금 가진** 권한입니다. `X-Accepted-OAuth-Scopes`는 그 주소를 부르는 데 필요한 권한이라 견주어 보면 남는 권한이 보입니다."])
    if not grants:
        for m in list(ASKED.finditer(text))[:20]:
            try:
                parts = urlsplit(m[0])
                query = parse_qs(parts.query, max_num_fields=200)
            except ValueError:
                continue
            powers = words(" ".join(query.get("scope", [])))[0]
            if query.get("access_type") == ["offline"] and powers and not any("stay" in p.kinds for p in powers):
                powers.append(power("offline_access"))
            put("이 주소가 달라는 권한", powers, notes=["주소에 적힌 앱 이름과 로그인 화면이 진짜여도, 그 앱을 만든 사람이 믿을 만하다는 뜻은 아닙니다."])
    if not grants:
        powers, unknown = words(text)
        sure = [p for p in powers if p.scope not in PLAIN]
        if powers and (sure or unknown == 0) and unknown <= max(3, len(powers)):
            put("붙여 넣은 권한", powers, notes=[f"권한의 모양이 아닌 낱말 {unknown}개는 건너뛰었습니다."] if unknown else ())
        else:
            said = {p.scope: p for p in (*screen(text), *sure)}
            put("허락 화면에 적힌 말", list(said.values()), notes=["화면의 문장으로 짐작했습니다. 주소창의 `scope=` 뒤를 붙여 넣으면 정확한 이름으로 봅니다."])
    if not grants:
        raise ValueError("권한을 찾지 못했습니다. 로그인 주소, `Mail.Read` 같은 이름의 목록, GitHub의 `X-OAuth-Scopes` 줄, 허락 화면의 글을 넣을 수 있습니다.")
    grants.sort(key=lambda g: min((SEVERITY_ORDER.index(f.severity) for f in g.findings), default=9))
    makers = {p.maker for g in grants for p in g.powers} - {"common"}
    return Looked(grants, [place for place in PLACES if place[0] in makers])


def judge(grant):
    kinds = {}
    for p in grant.powers:
        for kind in p.kinds:
            kinds.setdefault(kind, []).append(p.scope)
    stay = kinds.pop("stay", [])
    kinds.pop("login", None)

    def add(severity, title, scopes, why, fix):
        grant.findings.append(Finding(severity, title, list(dict.fromkeys(scopes))[:12], why, fix))

    if read := kinds.get("mailread"):
        add("높음", "내 메일을 모두 읽을 수 있음", read, "메일에는 다른 사이트의 **비밀번호 재설정 주소**와 인증번호가 옵니다. 메일을 읽는 앱은 그 사이트들의 계정까지 가져갈 수 있습니다. 청구서와 거래 내용도 보고 때를 기다립니다.", "메일 프로그램이나 일정 정리처럼 **메일을 읽어야만 하는 앱**이 아니면 허락하지 않습니다.")
    if send := kinds.get("mailsend"):
        add("높음" if read else "중간", "내 이름으로 메일을 보낼 수 있음", send, "진짜 내 주소에서 나가므로 받는 사람은 가짜인지 알 수 없습니다." + (" 읽기까지 있어서, 오가던 대화에 답장으로 끼어들어 '계좌가 바뀌었다'고 할 수 있습니다." if read else ""), "이미 허락했다면 보낸 편지함과 휴지통을 보고, 거래처에는 전화로 알립니다.")
    if rule := kinds.get("mailrule"):
        add("높음", "메일 규칙을 바꿀 수 있음", rule, "모든 메일을 다른 주소로 넘기거나, 은행과 보안 알림을 지우는 규칙을 만들 수 있습니다. 규칙은 **앱을 끊은 뒤에도 남습니다.**", "앱을 끊은 다음 메일의 필터와 자동 전달을 직접 열어 모르는 것을 지웁니다.")
    if files := kinds.get("files"):
        add("높음", "내 파일을 모두 볼 수 있음", files, "고른 파일 하나가 아니라 저장소 전체입니다. 신분증 사진과 계약서, 남이 나에게 공유한 파일까지 들어갑니다.", "고른 파일만 다루는 권한을 쓰는 앱이 있는지 봅니다. 파일 하나만 필요하면 내려받아 직접 올립니다.")
    if talk := kinds.get("talk"):
        add("높음", "대화 내용을 읽거나 다룰 수 있음", talk, "대화방에 오간 말과 파일, 거기 적어 둔 비밀번호까지 봅니다. 상대방은 허락한 적이 없습니다.", "대화를 다루는 앱이 아니면 허락하지 않습니다. 회사의 대화라면 관리자에게 먼저 묻습니다.")
    if admin := kinds.get("admin"):
        high = any(p.level == "높음" and "admin" in p.kinds for p in grant.powers)
        add("높음" if high else "중간", "회사나 조직의 관리에 닿음" if high else "회사나 조직의 정보를 볼 수 있음", admin, "내가 관리자라면 앱도 관리자만큼 할 수 있습니다. 새 계정을 만들거나 남의 권한을 올리는 데 쓰이고, 그렇게 만든 것은 앱을 끊어도 남습니다." if high else "구성원의 이름과 부서를 모아 다음에 속일 사람을 고르는 데 쓰입니다.", "회사가 고른 관리 도구가 아니면 끊고, 감사 기록에서 그 앱이 한 일을 봅니다." if high else "어떤 일에 필요한지 묻고, 답이 없으면 뺍니다.")
    if cloud := kinds.get("cloud"):
        high = any(p.level == "높음" and "cloud" in p.kinds for p in grant.powers)
        add("높음" if high else "중간", "클라우드의 자원에 닿음", cloud, "서버를 만들어 요금을 쓰게 하거나, 저장소와 데이터베이스를 가져갈 수 있습니다.", "사람의 계정으로 허락하지 말고, 필요한 자원만 다루는 서비스 계정을 따로 만듭니다.")
    if code := kinds.get("code"):
        high = any(p.level == "높음" and "code" in p.kinds for p in grant.powers)
        add("높음" if high else "중간", "코드를 읽거나 바꿀 수 있음", code, "코드를 바꾸면 그것을 받아 쓰는 사람과 서버에서 실행됩니다. 비공개 저장소에 적어 둔 열쇠도 읽습니다.", "저장소를 하나씩 고르는 방식을 씁니다. GitHub이라면 OAuth 앱보다 GitHub App이 좁게 줄 수 있습니다.")
    if keys := kinds.get("keyadd"):
        add("높음" if any(p.level == "높음" and "keyadd" in p.kinds for p in grant.powers) else "중간", "앱을 끊어도 남는 열쇠를 더할 수 있음", keys, "앱이 자기 열쇠를 내 계정에 더해 두면, 허락을 거둔 뒤에도 그 열쇠로 들어옵니다.", "앱을 끊은 다음 SSH 열쇠와 서명 열쇠의 목록에서 모르는 것을 지웁니다.")
    if people := kinds.get("people"):
        add("중간", "개인적인 자료를 볼 수 있음", people, "연락처, 일정, 주소 같은 자료는 나와 **내 주변 사람**을 속이는 데 쓰입니다.", "그 앱의 일에 꼭 필요한지 봅니다. 화면에서 항목마다 고를 수 있으면 필요 없는 것을 끕니다.")
    if other := kinds.get("other"):
        add("중간", "그 밖에 바꿀 수 있는 것이 있음", other, "아래 표에서 무엇을 바꿀 수 있는지 보세요.", "앱이 하는 일과 맞지 않으면 허락하지 않습니다.")
    if stay and grant.findings:
        add("중간", "내가 쓰지 않을 때도 계속 접근함", stay, "앱이 새 토큰을 스스로 받아 갑니다. 창을 닫거나 로그아웃해도 이어지고, **비밀번호를 바꾸는 것만으로는 끊기지 않을 수 있습니다.**", "비밀번호를 바꾸는 것과 별개로 '연결된 앱'에서 지웁니다.")
    if grant.everyone and grant.findings:
        add("높음", "모든 직원을 대신해 허락됨", ["ConsentType: AllPrincipals"], "관리자가 한 번 허락해서, 직원에게 묻지 않고 누구의 자료에든 이 권한을 쓸 수 있습니다.", "`Get-MgServicePrincipal`로 어떤 앱인지 찾고, 필요한 사람에게만 배정합니다.")
    grant.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    worst = grant.findings[0].severity if grant.findings else ""
    grant.verdict = {"높음": "앱을 만든 곳을 확실히 알지 못하면 허락하지 마세요", "중간": "이 앱이 하는 일에 필요한 권한인지 보세요"}.get(worst, "로그인이나 앱 자신의 자료에 쓰는 좁은 권한입니다")
    if not grant.findings:
        grant.notes.append("권한이 좁다는 뜻일 뿐, 앱이 믿을 만하다는 뜻은 아닙니다. 받아 간 메일 주소와 이름은 앱의 것이 됩니다.")
    if any(p.guess for p in grant.powers):
        grant.notes.append("'짐작'이라고 적힌 권한은 이름의 모양으로 풀었습니다. 정확한 뜻은 제공자의 문서에서 확인하세요.")
    return grant


PLACES = [
    ("google", "구글", ["`myaccount.google.com/connections`를 직접 쳐서 엽니다. 앱을 고르고 '연결 삭제'를 누릅니다.", "비밀번호를 바꾸면 **메일 권한을 가진 토큰은 끊기지만**, 드라이브나 연락처 같은 다른 권한과 Apps Script로 만든 앱은 그대로일 수 있습니다."]),
    ("microsoft", "마이크로소프트", ["개인 계정은 `account.live.com/consent/Manage`, 회사나 학교 계정은 `myapps.microsoft.com`에서 앱의 메뉴를 열어 권한을 거둡니다.", "서버가 있는 앱의 새로 고침 토큰은 본인이 비밀번호를 바꿔도 살아 있고, 90일 동안 이어집니다. 회사 계정이면 관리자에게 알리세요.",
                                    "관리자는 `Remove-MgOauth2PermissionGrant`로 허락을 지우고 `Revoke-MgUserSignInSession`으로 토큰을 끊습니다. 직원이 스스로 허락한 것은 관리 화면에서 거둘 수 없어 명령이 필요합니다."]),
    ("github", "GitHub", ["Settings → Applications → Authorized OAuth Apps에서 Revoke를 누릅니다.", "그다음 SSH 열쇠, 저장소의 Deploy keys와 Webhooks, Actions의 작업 파일에 모르는 것이 있는지 봅니다. 앱을 끊어도 남습니다."]),
    ("kakao", "카카오", ["카카오톡의 더보기 → 카카오계정 → 연결된 서비스 관리에서 끊습니다.", "'연결 끊기'는 카카오와의 연결만 풉니다. 이미 넘어간 정보는 그 서비스에서 탈퇴해야 지워집니다."]),
    ("slack", "슬랙", ["작업 공간의 앱 관리 화면에서 앱을 지웁니다. 작업 공간 전체에 깐 앱은 관리자만 지울 수 있습니다."]),
]
RISKS = [
    ("로그인 화면이 진짜였다", "이 속임수에서는 진짜 구글이나 마이크로소프트의 화면이 열립니다. 비밀번호도 2단계 인증도 뺏기지 않습니다. 내가 누른 '허용' 하나로 됩니다."),
    ("확인된 앱이라고 나온다", "'확인되지 않은 앱' 경고가 없어도 안심할 수 없습니다. 경고가 있다면 거기서 멈춥니다."),
    ("인사 담당자나 기자가 보낸 링크다", "문서를 보여 준다며 앱을 연결하게 합니다. 공유 문서는 앱을 연결하지 않아도 열립니다."),
    ("화면에 적힌 글자를 어딘가에 넣으라고 한다", "남이 준 코드를 `microsoft.com/devicelogin` 같은 곳에 넣으면, 그 사람의 기기가 내 계정으로 로그인됩니다. 내가 켠 기기에 뜬 코드만 넣습니다."),
]


def is_scope(text):
    """권한의 목록, 허락 기록, 허락 화면의 글인가. 로그인 주소는 로그인 연동 도구가 본다."""
    if len(text) > 300_000 or re.match(r"\s*(?:https?://\S{1,3000}[?&](?:scope|client_id)=\S*)\s*\Z", text):
        return False
    if RECORD.search(text) and re.search(r"(?:AllPrincipals|\bPrincipal\b)", text) and any(words(s)[0] for _n, s, _e in records(text)):
        return True
    if (m := HEADER.search(text)) and words(m[1])[0]:
        return True
    if len(text) < 20_000:
        found, unknown = words(text)
        sure = [p for p in found if p.scope not in PLAIN]
        if unknown == 0 and (sure and (len(found) > 1 or power(CUT.split(text.strip())[0]).maker in ("google", "microsoft")) or len(found) > 2):
            return True
        if len(text) < 5000 and SCREEN.search(text) and "{" not in text and len(screen(text)) >= 2:
            return True
    return False


COMPANY = """\
Id          : Xk2vQ0aT8UeLrB1nYw5cMg
ClientId    : 7d1f40c2-9a53-4b0e-8c6d-2f5e91a7b304
ConsentType : Principal
PrincipalId : 0b6a7c55-1c3e-4d92-a7f0-6e2d5b8c9f10
ResourceId  : 3c9e1d77-54aa-4f2b-9d18-b7a6c0e4f522
Scope       : openid profile offline_access Mail.ReadWrite Mail.Send MailboxSettings.ReadWrite

Id          : Pq7sT3dF9kWmZx4hLb8vNr
ClientId    : 51c8a9e0-3b7d-4f16-92ea-c04d6b1f8a27
ConsentType : AllPrincipals
PrincipalId :
ResourceId  : 3c9e1d77-54aa-4f2b-9d18-b7a6c0e4f522
Scope       : User.Read Calendars.Read Files.ReadWrite.AppFolder
"""
SAMPLES = {
    "screen": ("허락 화면의 글", "'문서 뷰어 플러스'에서 내 Google 계정에 액세스하려고 합니다\n\n이렇게 하면 문서 뷰어 플러스에서 다음 작업을 할 수 있습니다.\nGmail의 모든 이메일 읽기, 작성, 전송, 영구 삭제\n연락처 보기 및 다운로드\n모든 Google Drive 파일 보기, 수정, 만들기, 삭제\n"),
    "company": ("회사 계정의 허락 기록", COMPANY),
    "github": ("GitHub 토큰의 권한", "HTTP/2 200\ncontent-type: application/json; charset=utf-8\nx-oauth-scopes: admin:public_key, repo, workflow\nx-accepted-oauth-scopes: public_repo, repo\n"),
    "narrow": ("좁게 부탁하는 앱", "openid email profile https://www.googleapis.com/auth/drive.file"),
}


def register(app):
    @app.route("/tools/scope", methods=["GET", "POST"])
    def scope_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_scope(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("scope_tool.html", looked=looked, error=error, samples=SAMPLES, places=PLACES, risks=RISKS)
