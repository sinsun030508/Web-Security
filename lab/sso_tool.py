"""로그인 연동 살펴보기: OAuth·OIDC 로그인 주소와 제공자 설정, SAML 응답에서 빠진 확인을 찾는다.

어디에도 접속하지 않고 글로만 읽는다. 코드, 토큰, 이름은 가리고, 붙여 넣은 것은 저장하지 않는다.
서명이 맞는지는 계산하지 않는다. 서명이 '무엇을' 지키는지만 본다.
"""

import base64
import binascii
import json
import re
import zlib
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address
from urllib.parse import parse_qsl, unquote, urlsplit
from xml.etree import ElementTree

from flask import render_template, request

from lab.deep import TOPICS
from lab.pcap_base import SEVERITY_ORDER, clean, mask

MAX_TEXT, MAX_XML = 1_000_000, 700_000
SAML = "urn:oasis:names:tc:SAML:2.0:"
A, P, M, DS = f"{{{SAML}assertion}}", f"{{{SAML}protocol}}", f"{{{SAML}metadata}}", "{http://www.w3.org/2000/09/xmldsig#}"
ADDRESS = re.compile(r"[a-z][a-z0-9+.-]{1,40}://[^\s\"'<>]{1,20000}", re.I)
CARRIED = re.compile(r"\b(SAMLResponse|SAMLRequest)=([A-Za-z0-9%+/=_\-\r\n]{40,})")
PLAIN_NAMES = {"response_type", "response_mode", "code_challenge_method", "scope", "prompt", "access_type", "grant_type", "redirect_uri", "client_id", "audience", "resource", "error", "display", "acr_values", "max_age", "iss"}
WIDE = [
    (r"https://mail\.google\.com/?", "지메일의 모든 메일을 읽고 보내고 지움"), (r"\S*/auth/gmail\.(?:modify|send|readonly)", "지메일을 읽거나 보냄"), (r"https://www\.googleapis\.com/auth/drive(?:\.readonly)?", "구글 드라이브의 모든 파일을 봄"),
    (r"(?:https://graph\.microsoft\.com/)?Mail\.(?:Read|ReadWrite|Send)(?:\.All)?", "회사 메일을 읽거나 보냄"), (r"(?:https://graph\.microsoft\.com/)?(?:Files|Sites)\.(?:Read|ReadWrite|FullControl)\.All", "회사의 모든 파일을 봄"), (r"(?:https://graph\.microsoft\.com/)?Directory\.\S+", "회사의 계정 목록을 보거나 바꿈"),
    (r"repo|admin:\w+|delete_repo|workflow|write:packages", "GitHub의 비공개 저장소나 조직을 다룸"), (r"offline_access", "로그아웃한 뒤에도 계속 씀"),
]


@dataclass
class Finding:
    severity: str
    title: str
    proof: str
    why: str
    fix: str = ""
    deep: str = ""


@dataclass
class Looked:
    kind: str
    parts: list = field(default_factory=list)  # (이름, 값, 풀이)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def add(self, severity, title, proof, why, fix="", deep=""):
        if not any((f.title, f.proof) == (title, proof) for f in self.findings):
            self.findings.append(Finding(severity, title, clean(proof, 200), why, fix, deep))

    def part(self, name, value, what=""):
        if value and len(self.parts) < 60:
            self.parts.append((name, clean(str(value), 200), what))


def half(name):
    """누구인지 짐작할 만큼만 남긴 이름."""
    name = name.strip()
    left, at, right = name.partition("@")
    return f"{left[:2]}***{at}{right}" if at else f"{name[:4]}…({len(name)}글자)" if len(name) > 6 else mask(name)


def is_local(host):
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def open_http(url):
    """암호화 없이 다른 컴퓨터로 가는 주소인가."""
    try:
        parts = urlsplit(url)
        return parts.scheme.lower() == "http" and not is_local(parts.hostname or "")
    except ValueError:
        return False


def bare(url):
    """물음표 앞까지의 주소."""
    return re.split(r"[?#]", url, maxsplit=1)[0]


# ---- OAuth, OIDC ----

def pairs(url):
    try:
        parts = urlsplit(url)
        return dict(parse_qsl(parts.query, keep_blank_values=True, max_num_fields=200)), dict(parse_qsl(parts.fragment, keep_blank_values=True, max_num_fields=200))
    except ValueError:
        return {}, {}


def weak_state(value):
    if len(value) < 8 or re.fullmatch(r"\d{1,13}", value):
        return "너무 짧거나 숫자뿐이라 짐작할 수 있습니다."
    if re.match(r"(?:https?://|/)[\w./?=&%-]*\Z", value):
        return "돌아갈 주소만 적혀 있어 누구나 같은 값을 만들 수 있습니다."
    return ""


def look_ask(looked, url, query):
    """로그인을 시작하는 주소."""
    kinds = query.get("response_type", "").split()
    for name, value in list(query.items())[:40]:
        looked.part(name, value if name in PLAIN_NAMES else mask(value), {
            "response_type": "무엇을 돌려받을지", "redirect_uri": "돌려받을 주소", "scope": "앱이 얻는 권한", "state": "내가 시작한 로그인인지 확인하는 값", "nonce": "ID 토큰을 다시 쓰지 못하게 하는 값",
            "code_challenge": "PKCE: 코드를 훔쳐도 못 쓰게 하는 값", "code_challenge_method": "PKCE를 만드는 방법", "client_id": "로그인을 부탁하는 앱"}.get(name, ""))
    if open_http(url):
        looked.add("높음", "로그인 주소가 암호화되지 않음", bare(url), "같은 네트워크의 누구나 로그인 화면을 바꿔치기해 비밀번호를 받아 갈 수 있습니다.", "`https` 주소를 씁니다.")
    if "client_secret" in query:
        looked.add("높음", "앱의 비밀 값이 주소에 있음", f"client_secret={mask(query['client_secret'])}", "로그인 주소는 모든 방문자의 브라우저에 보입니다. 이 값이 있으면 앱인 척할 수 있습니다.", "비밀 값을 새로 발급받고, 서버가 코드를 토큰으로 바꿀 때만 씁니다.")
    if {"token", "id_token"} & set(kinds) and "code" not in kinds or "token" in kinds:
        looked.add("중간", "토큰을 주소로 바로 받음", f"response_type={query.get('response_type', '')}", "토큰이 주소의 `#` 뒤에 실려 와서 방문 기록과 페이지의 스크립트에 드러납니다. 지금의 권고(RFC 9700)는 이 방법을 쓰지 말라고 합니다.", "`response_type=code`와 PKCE를 씁니다.", "oauth")
    if "id_token" in kinds and "nonce" not in query:
        looked.add("중간", "nonce가 없음", f"response_type={query.get('response_type', '')}", "훔친 ID 토큰을 다른 로그인에 다시 넣어도 알아채지 못합니다. ID 토큰을 바로 받을 때는 꼭 있어야 하는 값입니다.", "로그인마다 새로 만든 `nonce`를 보내고, 토큰에 든 값과 견줍니다.")
    challenge = query.get("code_challenge")
    if "code" in kinds and not challenge:
        looked.add("중간", "PKCE가 없음", "code_challenge 없음", "돌아오는 길에 코드를 훔친 사람이 그 코드로 로그인할 수 있습니다. 휴대폰 앱과 화면만 있는 앱에는 꼭 필요하고, 서버가 있는 앱에도 권합니다(RFC 9700).", "로그인마다 `code_verifier`를 새로 만들고, 그 SHA-256을 `code_challenge`로 보냅니다.", "oauth")
    elif challenge and query.get("code_challenge_method", "plain") != "S256":
        looked.add("중간", "PKCE를 plain으로 씀", f"code_challenge_method={query.get('code_challenge_method', '(없음, plain으로 봄)')}", "`plain`은 확인할 값이 로그인 주소에 그대로 보여, 주소를 본 사람은 코드도 쓸 수 있습니다.", "`code_challenge_method=S256`으로 바꿉니다.", "oauth")
    state = query.get("state", "")
    if not state:
        if challenge or "nonce" in query:
            looked.add("낮음", "state가 없음", "state 없음", "PKCE나 nonce를 로그인한 브라우저와 묶어 두었다면 괜찮습니다. 그렇지 않으면 공격자가 자기 계정으로 시작한 로그인을 남의 브라우저에서 끝낼 수 있습니다.", "세션에 담아 둔 무작위 값을 `state`로 보내고, 돌아올 때 같은지 봅니다.", "csrf")
        else:
            looked.add("높음", "내가 시작한 로그인인지 확인할 수 없음", "state, nonce, code_challenge 모두 없음", "공격자가 자기 계정으로 시작한 로그인 주소를 남에게 열게 하면, 그 사람의 계정에 공격자의 로그인 수단이 연결됩니다.", "세션에 담아 둔 무작위 값을 `state`로 보내고, 돌아올 때 같은지 봅니다.", "csrf")
    elif weak := weak_state(state):
        looked.add("중간", "state를 짐작할 수 있음", mask(state), weak + " 그러면 확인하는 뜻이 없습니다.", "`secrets.token_urlsafe(32)`처럼 만든 값을 씁니다. 돌아갈 주소는 세션에 따로 담아 둡니다.", "csrf")
    back = query.get("redirect_uri", "")
    if open_http(back):
        looked.add("높음", "코드를 암호화 없이 돌려받음", bare(back), "로그인한 뒤의 코드가 네트워크에 그대로 보입니다.", "`https` 주소로 등록합니다.", "oauth")
    elif back and "://" in back and not back.lower().startswith("http"):
        looked.add("낮음", "앱의 이름으로 돌려받음", bare(back), "휴대폰에서는 다른 앱도 같은 이름을 등록해 코드를 가로챌 수 있습니다." + (" PKCE가 있어 훔쳐도 쓰지 못합니다." if challenge else " PKCE도 없습니다."), "`https` 주소를 쓰는 앱 링크(App Links, Universal Links)로 바꿉니다.", "oauth")
    if back and (re.search(r"\*|\.\.|%2e%2e|\\", back, re.I) or "@" in (urlsplit(back).netloc if "://" in back and "[" not in back else "")):
        looked.add("높음", "돌려받을 주소를 비틀었음", back, "주소를 비교하는 코드를 속이려는 모양입니다. 제공자가 앞부분만 견주면 코드가 다른 곳으로 갑니다.", "제공자는 등록한 주소와 글자까지 똑같은지 견줘야 합니다.", "oauth")
    elif back and (extra := [k for k, v in pairs(back)[0].items() if re.match(r"(?:https?:)?//", v)]):
        looked.add("중간", "돌려받을 주소 안에 또 다른 주소가 있음", f"{bare(back)}?{extra[0]}=…", "돌아온 페이지가 그 주소로 다시 보내면 코드나 토큰이 함께 새어 나갑니다.", "다음에 갈 곳은 세션에 담아 두고, 돌려받을 주소는 하나로 고정합니다.", "redirect")
    for word in query.get("scope", "").split()[:50]:
        for pattern, what in WIDE:
            if re.fullmatch(pattern, word, re.I):
                looked.add("낮음", "넓은 권한을 달라고 함", word, f"허락하면 이 앱은 비밀번호 없이도 다음 일을 할 수 있습니다: {what}. 비밀번호를 바꿔도 이 허락은 남을 수 있습니다. 남이 보낸 링크라면 진짜 로그인 화면이어도 허락하지 마세요.", "꼭 필요한 권한만 부탁합니다. 이미 허락했다면 계정 설정의 '연결된 앱'에서 끊습니다. 권한마다 무엇을 할 수 있는지와 끊는 법은 '연결된 앱의 권한 살펴보기'(`/tools/scope`)에 있습니다.")


def look_back(looked, url, query, piece, asked):
    """로그인을 마치고 돌아온 주소."""
    whole = {**query, **piece}
    for name, value in list(whole.items())[:40]:
        looked.part(name, value if name in PLAIN_NAMES or name == "error_description" else mask(value), {"code": "한 번만 쓰는 코드", "state": "시작할 때 보낸 값과 같아야 함", "iss": "로그인을 해 준 곳", "access_token": "계정에 들어가는 열쇠", "id_token": "누구인지 적은 증명"}.get(name, ""))
    held = [n for n in ("access_token", "id_token", "refresh_token") if n in whole]
    if held:
        where = "`?` 뒤라서 서버와 중간 장비의 기록에도 남습니다" if held[0] in query else "`#` 뒤라서 서버에는 가지 않지만 방문 기록과 페이지의 스크립트에는 보입니다"
        looked.add("높음" if held[0] in query or "refresh_token" in held else "중간", "주소에 토큰이 실려 있음", f"{', '.join(held)}", f"토큰이 주소의 {where}. 이 주소를 붙여 넣었다면 그 토큰은 이미 새어 나간 것으로 보고 끊으세요.", "`response_type=code`와 PKCE를 써서 토큰은 서버끼리 주고받습니다.", "oauth")
    if open_http(url):
        looked.add("높음", "코드를 암호화 없이 돌려받음", bare(url), "로그인한 뒤의 코드가 네트워크에 그대로 보입니다.", "`https` 주소로 등록합니다.", "oauth")
    if "error" not in whole:
        if asked and asked.get("state") and whole.get("state") != asked["state"]:
            looked.add("높음", "시작할 때와 다른 state로 돌아옴", f"보낸 값 {mask(asked['state'])}, 돌아온 값 {mask(whole.get('state', ''))}", "내가 시작한 로그인이 아닙니다. 서버가 여기서 멈추지 않으면 남의 계정이 연결됩니다.", "세션에 담아 둔 값과 다르면 로그인을 끝내지 않습니다.", "csrf")
        elif not asked and not whole.get("state"):
            looked.add("중간", "state 없이 돌아옴", bare(url), "PKCE나 nonce로 확인하지 않는다면, 남이 시작한 로그인을 내 브라우저에서 끝내게 할 수 있습니다.", "세션에 담아 둔 무작위 값을 `state`로 보내고, 돌아올 때 같은지 봅니다.", "csrf")


def look_exchange(looked, text):
    """코드나 비밀번호를 토큰으로 바꾸는 요청의 본문."""
    body = dict(parse_qsl(re.sub(r"\s*\n\s*(?=&|\w+=)", "&", text.strip()).replace("&&", "&"), keep_blank_values=True, max_num_fields=200))
    for name, value in list(body.items())[:40]:
        looked.part(name, value if name in PLAIN_NAMES else mask(value))
    kind = body.get("grant_type", "")
    if kind == "password":
        looked.add("높음", "앱이 비밀번호를 직접 받음", "grant_type=password", "앱이 사용자의 비밀번호를 그대로 만집니다. 2단계 인증도 거치지 않습니다. RFC 9700은 이 방법을 쓰지 말라고 못 박았습니다.", "로그인 화면으로 보내는 `authorization_code`와 PKCE로 바꿉니다.")
    if kind == "authorization_code" and "code_verifier" not in body:
        looked.add("중간", "PKCE가 없음", "code_verifier 없음", "코드를 훔친 사람이 그대로 토큰으로 바꿀 수 있습니다.", "`code_verifier`를 함께 보냅니다. 제공자는 없으면 거절하도록 정합니다.", "oauth")
    if body.get("redirect_uri") and open_http(body["redirect_uri"]):
        looked.add("높음", "코드를 암호화 없이 돌려받음", bare(body["redirect_uri"]), "로그인한 뒤의 코드가 네트워크에 그대로 보입니다.", "`https` 주소로 등록합니다.", "oauth")


def look_addresses(text):
    looked, asked = Looked("OAuth 로그인"), None
    for url in ADDRESS.findall(text)[:20]:
        query, piece = pairs(url)
        if query.get("response_type") and ("client_id" in query or "redirect_uri" in query):
            looked.part("로그인을 시작하는 주소", bare(url))
            look_ask(looked, url, query)
            asked = query
        elif {"code", "access_token", "id_token"} & {*query, *piece} or "error" in query and "state" in query:
            looked.part("돌아온 주소", bare(url))
            look_back(looked, url, query, piece, asked)
    if not looked.parts:
        return None
    looked.notes.append("주소에 보이는 것만 보았습니다. `state`를 정말 견주는지, 제공자가 돌려받을 주소를 글자까지 견주는지는 서버의 코드에 달려 있습니다.")
    return looked


def look_provider(data):
    looked = Looked("제공자 설정")

    def words(name):
        value = data.get(name)
        return [v for v in value if isinstance(v, str)][:60] if isinstance(value, list) else []
    for name in ("issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "registration_endpoint", "device_authorization_endpoint"):
        url = data.get(name)
        if isinstance(url, str):
            looked.part(name, url)
            if open_http(url):
                looked.add("높음", "암호화되지 않은 주소가 있음", f"{name}: {bare(url)}", "중간에서 로그인 화면이나 서명 키를 바꿔치기할 수 있습니다. 서명 키(`jwks_uri`)를 바꾸면 아무 사람의 토큰이나 만들 수 있습니다.", "모든 주소를 `https`로 바꿉니다.")
    for name in ("response_types_supported", "grant_types_supported", "code_challenge_methods_supported", "id_token_signing_alg_values_supported", "token_endpoint_auth_methods_supported"):
        looked.part(name, ", ".join(words(name)))
    signs = words("id_token_signing_alg_values_supported")
    if any(s.lower() == "none" for s in signs):
        looked.add("높음", "서명 없는 토큰을 허락함", "id_token_signing_alg_values_supported: none", "서명이 없으면 누구나 원하는 사람의 ID 토큰을 만들 수 있습니다. 앱이 토큰에 적힌 방식을 그대로 믿으면 뚫립니다.", "`none`을 빼고, 앱에서는 받을 방식을 하나로 정합니다.", "jwt")
    if any(s.startswith("HS") for s in signs):
        looked.add("낮음", "앱의 비밀 값으로 서명하는 방식을 허락함", "id_token_signing_alg_values_supported: " + ", ".join(s for s in signs if s.startswith("HS")), "앱의 비밀 값을 아는 사람은 토큰도 만들 수 있습니다. 공개 키와 섞어 쓰면 방식을 속이는 공격의 재료가 됩니다.", "`RS256`이나 `ES256`만 씁니다.", "jwt")
    grants = words("grant_types_supported")
    if "password" in grants:
        looked.add("중간", "앱이 비밀번호를 직접 받는 방법을 허락함", "grant_types_supported: password", "2단계 인증을 거치지 않고 비밀번호만으로 토큰을 얻습니다. 비밀번호를 대입하는 공격에도 쓰입니다.", "이 방법을 끕니다.", "brute")
    if "implicit" in grants:
        looked.add("낮음", "토큰을 주소로 바로 주는 방법을 허락함", "grant_types_supported: implicit", "토큰이 방문 기록과 스크립트에 드러납니다. 앱마다 끌 수 있으면 꺼 둡니다.", "`authorization_code`와 PKCE만 허락합니다.", "oauth")
    pkce = words("code_challenge_methods_supported")
    if "authorization_endpoint" in data and "S256" not in pkce:
        looked.add("중간" if pkce else "낮음", "PKCE의 S256을 알리지 않음", f"code_challenge_methods_supported: {', '.join(pkce) or '없음'}", "지원하는지 이 설정만으로는 알 수 없습니다. 지원하지 않으면 훔친 코드를 막을 방법이 줄어듭니다." if not pkce else "`plain`은 주소를 본 사람에게 확인할 값이 그대로 보입니다.", "제공자가 `S256`을 지원하는지 확인하고, 앱에서 켭니다.", "oauth")
    looked.notes.append("이것은 할 수 있는 일의 목록입니다. 앱마다 무엇을 켰는지는 제공자의 관리 화면에서 확인하세요.")
    return looked


# ---- SAML ----

def unpack(value):
    """SAMLResponse나 SAMLRequest의 값(base64, 때로는 deflate)을 XML 글로. 아니면 빈 글."""
    value = re.sub(r"\s+", "", unquote(value) if "%" in value else value).replace("-", "+").replace("_", "/")
    try:
        data = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except (binascii.Error, ValueError):
        return ""
    if not data.lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"<"):
        try:
            data = zlib.decompressobj(-15).decompress(data, MAX_XML)
        except zlib.error:
            return ""
    text = data.decode("utf-8", "replace").lstrip("\ufeff")
    return text if text.lstrip().startswith("<") else ""


def saml_text(text):
    """붙여 넣은 글 안의 SAML 문서. 없으면 빈 글."""
    text = text.strip().lstrip("\ufeff").strip()[:MAX_TEXT]
    if text.startswith("<"):
        return text if SAML in text[:20_000] else ""
    if m := CARRIED.search(text):
        return unpack(m[2])
    if len(text) > 100 and re.fullmatch(r"[A-Za-z0-9%+/=_\-\s]+", text):
        found = unpack(text)
        return found if SAML in found[:20_000] else ""
    return ""


def when(value):
    try:
        return datetime.fromisoformat(re.sub(r"\.\d+", "", value or "").replace("Z", "+00:00"))
    except ValueError:
        return None


def short(tag):
    return tag.rsplit("}", 1)[-1]


def words_in(node):
    return "".join(node.itertext()).strip() if node is not None else ""


def look_signatures(looked, root, up):
    """서명마다 무엇을 지키는지 따라가, 지켜지는 요소를 모두 모은다."""
    ids, kept, signs = {}, set(), [n for n in root.iter(DS + "Signature")]
    for node in root.iter():
        for name in ("ID", "Id", "id", "AssertionID"):
            if node.get(name):
                ids.setdefault(node.get(name), []).append(node)
                break
    if twice := [k for k, v in ids.items() if len(v) > 1]:
        looked.add("높음", "같은 번호를 가진 요소가 둘 이상", f"ID={twice[0]}", "서명을 확인하는 코드와 이름을 읽는 코드가 서로 다른 요소를 고를 수 있습니다. 서명 바꿔치기(XSW)에 쓰는 모양입니다.", "번호가 겹치면 거절합니다.")
    for sign in signs[:20]:
        method = sign.find(f"{DS}SignedInfo/{DS}SignatureMethod")
        name = (method.get("Algorithm") if method is not None else "") or ""
        if "hmac" in name:
            looked.add("높음", "비밀 값으로 만든 서명", name, "공개 키를 비밀 값처럼 써서 서명을 만드는 공격에 쓰입니다. SAML에서는 쓸 일이 없습니다.", "받을 서명 방식을 RSA나 ECDSA의 SHA-256 이상으로 정합니다.")
        elif re.search(r"sha1\Z|md5\Z", name):
            looked.add("중간", "오래된 서명 방식(SHA-1)", name, "같은 해시가 나오는 다른 문서를 만들 수 있게 된 방식입니다.", "제공자의 설정에서 서명을 SHA-256으로 바꿉니다.")
        for change in sign.iter(DS + "Transform"):
            way = change.get("Algorithm") or ""
            if not re.search(r"#enveloped-signature\Z|exc-c14n#(?:WithComments)?\Z", way):
                looked.add("높음" if "xslt" in way.lower() or "xpath" in way.lower() else "중간", "서명하기 전에 문서를 바꾸는 규칙", way, "허락된 두 가지가 아닌 변환입니다. 문서의 일부만 서명한 것처럼 만들거나 서버에서 코드를 돌리는 데 쓰입니다.", "SAML 규격이 허락하는 두 가지(enveloped-signature, exc-c14n)만 받습니다.")
        points = [r.get("URI") for r in sign.findall(f"{DS}SignedInfo/{DS}Reference")]
        if len(points) != 1 or not points[0]:
            looked.add("중간", "서명이 무엇을 지키는지 적지 않음", f"Reference {len(points)}개, URI={points[0] if points else '없음'}", "규격은 서명 하나가 감싼 요소의 번호 하나를 가리키라고 합니다.", "번호가 없는 서명은 거절합니다.")
        parent = up.get(sign)
        for point in points[:5]:
            target = ids.get((point or "").lstrip("#"), [None])[0] if point else root if point == "" else None
            if target is None:
                looked.add("높음", "서명이 가리키는 요소가 없음", f"URI={point}", "서명이 지키는 것이 이 문서 안에 없습니다.", "거절합니다.")
                continue
            if target is not parent:
                looked.add("높음", "서명이 자기를 감싼 요소가 아닌 곳을 가리킴", f"{short(parent.tag) if parent is not None else '?'} 안의 서명이 {short(target.tag)}({point})을 가리킴", "서명은 맞아도 지키는 것은 다른 요소입니다. 서명 바꿔치기(XSW)의 대표적인 모양입니다.", "서명이 가리킨 바로 그 요소에서만 이름을 읽습니다.")
            kept.update(target.iter())
    return signs, kept


def look_assertion(looked, node, kept, root, up, signed):
    name = node.find(f"{A}Subject/{A}NameID")
    who = half(words_in(name)) if name is not None else "(이름 없음)"
    safe = node in kept
    looked.part("로그인하는 사람", who, "서명이 지킴" if safe else "서명이 지키지 않음")
    if up.get(node) is not root and root.tag == P + "Response":
        looked.add("높음", "엉뚱한 자리에 든 로그인 증명", f"{short(up[node].tag)} 안의 Assertion({who})", "진짜 증명을 여기로 옮겨 서명을 살려 두고, 원래 자리에는 가짜를 넣는 공격(XSW)의 모양입니다.", "응답 바로 아래의 증명 하나만 받습니다.")
    if signed and not safe:
        looked.add("높음", "서명되지 않은 로그인 증명이 섞여 있음", f"Assertion ID={node.get('ID')}, 이름 {who}", "문서에 맞는 서명이 있어도 이 증명은 지키지 않습니다. 앱이 서명의 유무만 보고 첫 번째 증명에서 이름을 읽으면, 적힌 사람으로 로그인됩니다.", "서명이 가리킨 바로 그 요소에서만 이름을 읽고, 증명이 둘 이상이면 거절합니다.")
    limits = node.find(A + "Conditions")
    looked.part("받는 앱(Audience)", ", ".join(words_in(a) for a in node.iter(A + "Audience")), "이 증명을 쓸 수 있는 앱")
    if next(node.iter(A + "Audience"), None) is None:
        looked.add("중간", "어느 앱에 준 증명인지 적지 않음", "Audience 없음", "같은 제공자를 쓰는 다른 앱에서 받은 증명을 이 앱에 그대로 넣어 로그인할 수 있습니다.", "제공자의 설정에 앱의 이름(Entity ID)을 넣고, 앱은 자기 이름인지 확인합니다.")
    data = node.find(f"{A}Subject/{A}SubjectConfirmation/{A}SubjectConfirmationData")
    end = when(data.get("NotOnOrAfter") if data is not None else "") or when(limits.get("NotOnOrAfter") if limits is not None else "")
    start = when(node.get("IssueInstant"))
    if not end:
        looked.add("중간", "끝나는 때가 없음", "NotOnOrAfter 없음", "한 번 새어 나간 증명을 언제까지나 다시 쓸 수 있습니다.", "몇 분 안에 끝나게 하고, 한 번 쓴 증명의 번호는 기억해 두고 거절합니다.")
    elif start and start.tzinfo and end.tzinfo:
        looked.part("쓸 수 있는 때", f"{start:%Y-%m-%d %H:%M:%S}부터 {end:%Y-%m-%d %H:%M:%S}까지", "세계 표준시")
        if (end - start).total_seconds() > 3600:
            looked.add("낮음", "너무 오래 쓸 수 있음", f"{(end - start).total_seconds() / 3600:,.0f}시간", "증명은 로그인하는 순간에만 필요합니다. 길수록 훔쳐서 다시 쓸 틈이 많습니다.", "5분 안팎으로 줄입니다.")
    if data is None or not data.get("Recipient"):
        looked.add("낮음", "받을 주소가 적혀 있지 않음", "Recipient 없음", "증명을 다른 주소로 가져가도 알아챌 단서가 하나 줄어듭니다.", "제공자가 받을 주소를 적게 하고, 앱은 자기 주소인지 확인합니다.")
    if data is None or not data.get("InResponseTo"):
        looked.add("낮음", "어느 요청의 답인지 적지 않음", "InResponseTo 없음", "제공자의 화면에서 시작한 로그인이면 정상입니다. 다만 훔친 증명을 남의 브라우저에 넣는 것을 막기 어렵습니다.", "되도록 앱에서 시작한 로그인만 받고, 보낸 요청의 번호와 견줍니다.")
    for item in list(node.iter(A + "Attribute"))[:20]:
        looked.part(clean(item.get("FriendlyName") or item.get("Name") or "", 80), ", ".join(half(words_in(v)) for v in list(item)[:5]), "" if safe else "서명이 지키지 않음")


def look_saml(text):
    if re.search(r"<!DOCTYPE|<!ENTITY", text):
        looked = Looked("SAML")
        looked.add("높음", "로그인 문서에 DTD가 있음", "<!DOCTYPE", "정상적인 SAML에는 없습니다. 서버의 파일을 읽거나 서버를 멈추게 하는 데 쓰입니다. 안의 내용은 읽지 않았습니다.", "`<!DOCTYPE`이 든 문서는 읽기 전에 거절합니다.", "xxe")
        return looked
    if len(text) > MAX_XML:
        raise ValueError("너무 큽니다. 로그인 한 번의 응답만 넣어 주세요.")
    try:
        root = ElementTree.fromstring(re.sub(r"\A\s*<\?xml[^>]*\?>", "", text))
    except (ElementTree.ParseError, ValueError, RecursionError):
        raise ValueError("XML을 읽을 수 없습니다. 앞이나 뒤가 잘리지 않았는지 확인해 주세요.") from None
    up = {child: node for node in root.iter() for child in node}
    looked = Looked({"Response": "SAML 응답", "AuthnRequest": "SAML 로그인 요청", "EntityDescriptor": "SAML 설정(메타데이터)", "EntitiesDescriptor": "SAML 설정(메타데이터)", "Assertion": "SAML 증명"}.get(short(root.tag), "SAML"))
    looked.part("종류", short(root.tag))
    issuer = root.find(A + "Issuer")
    looked.part("보낸 곳(Issuer)", words_in(issuer) or root.get("entityID"))
    for name in ("Destination", "AssertionConsumerServiceURL", "InResponseTo"):
        looked.part(name, root.get(name))
        if root.get(name) and open_http(root.get(name)):
            looked.add("높음", "로그인 문서를 암호화 없이 보냄", f"{name}={root.get(name)}", "네트워크에서 증명을 훔쳐 그 사람으로 로그인할 수 있습니다.", "`https` 주소로 바꿉니다.")
    signs, kept = look_signatures(looked, root, up)
    if m := re.search(r"<(?:[\w-]{1,30}:)?(NameID|AttributeValue|Audience)\b[^>]{0,1000}>([^<]{0,300})<!--", text):
        looked.add("높음", "이름 가운데에 주석이 끼어 있음", f"{m[1]}: {half(m[2]) if m[2].strip() else '(빈 글)'}<!-- … -->", "서명은 주석을 빼고 계산하므로 그대로 맞지만, 이름을 읽는 코드는 주석 앞까지만 읽기도 합니다. `admin@corp.example<!---->.evil.example`로 만든 계정이 `admin@corp.example`이 됩니다.",
                   "주석이 든 문서를 거절하고, SAML 라이브러리를 새 판으로 올립니다.")
    if looked.kind in ("SAML 응답", "SAML 증명"):
        found = list(root.iter(A + "Assertion"))
        for node in found[:10]:
            look_assertion(looked, node, kept, root, up, bool(signs))
        hidden = next(root.iter(A + "EncryptedAssertion"), None)
        if not signs and hidden is None and found:
            looked.add("높음", "서명이 없음", "Signature 없음", "누구나 이름을 바꿔 적어 보낼 수 있습니다. 앱이 이런 응답을 받아 주면 아무 계정으로나 들어갑니다.", "제공자에서 증명에 서명하게 하고, 앱에서 서명을 꼭 요구합니다(`wantAssertionsSigned`).")
        if hidden is not None:
            looked.notes.append("증명이 암호화되어 있어 안의 이름과 기한은 볼 수 없습니다. 암호화는 내용을 가릴 뿐, 누가 보냈는지는 서명이 알려 줍니다." + ("" if signs else " 겉에는 서명이 없으니, 안에 서명이 있는지 제공자의 설정에서 확인하세요."))
        status = root.find(f"{P}Status/{P}StatusCode")
        if status is not None and not (status.get("Value") or "").endswith(":Success"):
            looked.notes.append(f"로그인에 실패했다는 응답입니다: `{clean((status.get('Value') or '').rsplit(':', 1)[-1], 60)}`")
    for part in list(root.iter(M + "SPSSODescriptor"))[:20]:
        if (part.get("WantAssertionsSigned") or "").lower() not in ("true", "1"):
            looked.add("중간", "서명된 증명을 요구하지 않음", "WantAssertionsSigned가 true가 아님", "앱이 응답 전체의 서명이라도 확인하면 괜찮지만, 이 설정만으로는 알 수 없습니다.", "`WantAssertionsSigned=\"true\"`로 바꾸고, 서명 없는 응답을 보내 거절하는지 시험합니다.")
    for part in list(root.iter())[:5000]:
        if part.tag.startswith(M) and open_http(part.get("Location") or ""):
            looked.add("높음", "로그인 문서를 암호화 없이 보냄", f"{short(part.tag)}: {part.get('Location')}", "네트워크에서 증명을 훔쳐 그 사람으로 로그인할 수 있습니다.", "`https` 주소로 바꿉니다.")
    looked.notes.append("서명의 값이 맞는지는 계산하지 않았습니다. 서명이 무엇을 지키는지와 빠진 확인만 보았고, 앱이 정말 거절하는지는 앱에서 시험해야 합니다.")
    return looked


# ---- 붙여 넣은 글 ----

def provider_json(text):
    if not re.match(r"\s*\{", text) or '"issuer"' not in text[:200_000] or not re.search(r'"(?:authorization|token)_endpoint"', text[:200_000]):
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def is_sso(text):
    head = text.strip()[:MAX_TEXT]
    if head.startswith("<"):
        return bool(re.match(r"(?:<\?xml[^>]{0,200}\?>\s*)?<(?:[\w-]{1,30}:)?(?:Response|AuthnRequest|Assertion|EntityDescriptor|EntitiesDescriptor)\b", head)) and SAML in head[:20_000]
    if CARRIED.match(head) or re.match(r"[a-z]+://\S+\bSAML(?:Response|Request)=", head):
        return True
    if re.match(r"[a-z][a-z0-9+.-]{1,40}://", head, re.I):
        first = head.split()[0]
        return bool(re.search(r"[?&]response_type=", first) and re.search(r"[?&](?:client_id|redirect_uri)=", first))
    if re.match(r"(?:PD94|PHNhbWw|PFJlc3|PHNhb|PG5z|77u/PD)", head) or re.match(r"[A-Za-z0-9+/]{100}", head):
        return bool(saml_text(head))
    return bool(provider_json(head)) or bool(re.match(r"grant_type=\w", head))


def look_sso(text):
    text = text.strip()[:MAX_TEXT]
    if not text:
        raise ValueError("로그인 주소, 제공자의 설정(JSON), SAML 응답 가운데 하나를 붙여 넣어 주세요.")
    if data := provider_json(text):
        looked = look_provider(data)
    elif found := saml_text(text):
        looked = look_saml(found)
        if (m := CARRIED.search(text)) and m[1] == "SAMLResponse" and re.match(r"[a-z]+://", text):
            looked.add("중간", "로그인 증명이 주소에 실려 있음", "SAMLResponse=…", "주소는 방문 기록과 서버의 기록에 남습니다.", "응답은 POST로 보냅니다(HTTP-POST 바인딩).")
    elif re.match(r"(?:\w{1,40}=[^\n&]*[&\n]){0,10}grant_type=", text):
        looked = Looked("토큰을 받는 요청")
        look_exchange(looked, text)
    else:
        looked = look_addresses(text)
    if not looked:
        raise ValueError("로그인 연동에 쓰는 글이 아닌 것 같습니다. `response_type`이 든 로그인 주소, `/.well-known/openid-configuration`의 내용, `SAMLResponse`의 값이나 풀어 쓴 XML을 넣어 주세요.")
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def assertion(ident, name, role, signed="", audience="https://hr.example/saml"):
    """연습용 증명 하나. signed는 서명이 가리킬 번호."""
    sign = f"""
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#{signed}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>c2FtcGxlLWRpZ2VzdA==</ds:DigestValue></ds:Reference>
    </ds:SignedInfo><ds:SignatureValue>c2FtcGxlLXNpZ25hdHVyZQ==</ds:SignatureValue></ds:Signature>""" if signed else ""
    return f"""  <saml:Assertion ID="{ident}" Version="2.0" IssueInstant="2028-02-14T05:21:08Z">
    <saml:Issuer>https://login.corp.example/idp</saml:Issuer>{sign}
    <saml:Subject><saml:NameID>{name}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="2028-02-14T05:26:08Z" Recipient="https://hr.example/saml/acs" InResponseTo="_req71"/></saml:SubjectConfirmation></saml:Subject>
    <saml:Conditions NotBefore="2028-02-14T05:20:38Z" NotOnOrAfter="2028-02-14T05:26:08Z"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
    <saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>{role}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
  </saml:Assertion>"""


def response(*inside):
    return f"""<samlp:Response xmlns:samlp="{SAML}protocol" xmlns:saml="{SAML}assertion" ID="_resp71" Version="2.0" IssueInstant="2028-02-14T05:21:08Z" Destination="https://hr.example/saml/acs" InResponseTo="_req71">
  <saml:Issuer>https://login.corp.example/idp</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="{SAML}status:Success"/></samlp:Status>
""" + "\n".join(inside) + "\n</samlp:Response>\n"


SAMPLES = {
    "url": ("로그인 주소", "https://accounts.example/oauth/authorize?response_type=code&client_id=book-club&redirect_uri=https%3A%2F%2Fbooks.example%2Fcallback%3Fnext%3Dhttps%3A%2F%2Fbooks.example%2F&scope=openid%20email%20offline_access&state=%2Fmypage\nhttps://books.example/callback?code=SplxlOBeZQQYbYS6WxSbIA&state=%2Forders"),
    "provider": ("제공자 설정", json.dumps({"issuer": "https://login.club.example", "authorization_endpoint": "https://login.club.example/authorize", "token_endpoint": "https://login.club.example/token", "jwks_uri": "http://login.club.example/keys", "response_types_supported": ["code", "token"],
                                       "grant_types_supported": ["authorization_code", "password"], "id_token_signing_alg_values_supported": ["RS256", "none"], "code_challenge_methods_supported": ["plain"]}, indent=2)),
    "saml": ("SAML 응답", response(assertion("_forged9", "director@corp.example", "admin"), "  <samlp:Extensions>\n" + assertion("_real71", "intern@corp.example", "user", "_real71") + "\n  </samlp:Extensions>")),
}


def register(app):
    @app.route("/tools/sso", methods=["GET", "POST"])
    def sso_tool():
        looked = error = None
        if request.method == "POST":
            key = request.form.get("sample")
            try:
                looked = look_sso(SAMPLES[key][1] if key in SAMPLES else request.form.get("text", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("sso_tool.html", looked=looked, error=error, samples=SAMPLES, topics=TOPICS)
