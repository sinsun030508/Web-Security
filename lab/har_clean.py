"""브라우저의 네트워크 기록(HAR)에서 비밀 값을 찾아 가린다.

같은 값은 어디에 있든 같은 이름표(REDACTED-TOKEN-1)로 바꾼다. 받는 사람은 값을 모르는 채로, 토큰이 언제 바뀌었는지는 볼 수 있다.
찾은 값은 이 안에서만 쓰고, 결과 화면이나 기록에 남기지 않는다.
"""

import base64
import binascii
import html
import json
import re
import urllib.parse
from dataclasses import dataclass, field

from lab.har import NOT_HAR
from lab.key_shapes import SHAPES
from lab.reply_tool import flat_key

MOST_ENTRIES, DEEP = 20_000, 60
KINDS = {"COOKIE": "쿠키", "TOKEN": "토큰", "PASSWORD": "비밀번호나 인증 번호", "KEY": "서비스의 열쇠", "EMAIL": "메일 주소", "PHONE": "전화번호", "RRN": "주민등록번호", "CARD": "카드 번호"}
TAG = re.compile(rf"REDACTED-(?:{'|'.join(KINDS)})-\d+")

PASSWORD = re.compile(r"(?:^|_)(?:pass(?:word|wd|phrase|code)?|pwd|userpw|user_pw|pw|new_?password\d?|otp|totp|pin|mfa_code|otp_code|sms_code|verification_code|cvc|cvv|cvc2|cvv2|security_code|client_secret|secret|private_key|recovery_code|backup_code)(?:_?(?:confirm|confirmation|check|again|old|new|current|hash|value|\d))?$|비밀번호|인증번호")
CARD = re.compile(r"(?:^|_)(?:card_?(?:number|no|num)|cc_?(?:number|num)|cardnumber|account_number)$|카드번호|계좌번호")
TOKEN = re.compile(r"(?:^|_)token$|(?:^|_)(?:api_?key|access_?key(?:_id)?|session(?:_?id)?|sess|sid|jsessionid|phpsessid|auth|authorization|jwt|bearer|ticket|credential|credentials|assertion|client_assertion|saml_?response|saml_?request|code_verifier|refresh|nonce|csrf|xsrf|csrfmiddlewaretoken|requestverificationtoken|authenticity_token|x_amz_signature|x_amz_credential|x_amz_security_token|x_goog_signature|x_goog_credential|signature|sig|hmac|invite_code|magic|hash_key|subscription_key)$|(?:csrf|xsrf|jwt|api_?key|accesstoken|refreshtoken|idtoken|authtoken|sessionid)")
ONLY_URL = re.compile(r"^(?:code|state|key|t|h|hash|auth_key|policy|password_reset|se|sp)$")  # 주소에서만, 값이 길고 무작위일 때
SAFE_NAME = re.compile(r"(?:_type|_url|_uri|_endpoint|_length|_count|_name|_expires\w{0,10}|_at|_expiry|_method|_status|_enabled|_required|_outcome|_policy|_strength|_supported)$|(?:^|_)(?:page|next|continuation|cancel|sync)_token$|^(?:token_type|response_type|grant_type|x_csrf_protection|www_authenticate|proxy_authenticate|access_control_\w{1,40}|sec_\w{1,40}|authority)$")
HEADER = re.compile(r"^(?:authorization|proxy_authorization|x_[\w]{0,40}(?:auth|token|key|secret|session|signature|jwt|credential|csrf|xsrf|password)\w{0,20}|(?:api|access|auth|session|csrf|xsrf|private|id|refresh)_?(?:key|token|secret|id)|apikey|cf_access_\w{1,30}|ocp_apim_subscription_key|dpop|x_forwarded_access_token|sec_websocket_protocol)$")
LINKS = {"referer", "location", "origin", "content_location", "link", "refresh", "report_to", "x_original_url"}
SESSION = re.compile(r"(?i)sess|sid\b|auth|token|jwt|login|remember|identity|\bid_|ticket|connect\.sid|sso|saml|account|user|cred")
TRACK = re.compile(r"(?i)^(?:_ga|_gid|_gat|_gcl|_fbp|_fbc|__utm|_hj|ajs_|amplitude|mp_|optimizely|_clck|_clsk|intercom|NID|1P_JAR|datr|fr$|IDE$|__cf_bm|_cfuvid|wcs_bt|_uetsid|_uetvid)")
SMALL = re.compile(r"(?i)(?:true|false|null|none|undefined|yes|no|on|off|\*{1,40}|deleted|bearer|basic|\[?redacted\]?|\[?filtered\]?|x{4,40})?")

URL = re.compile(r"(?i)\b(?:https?|wss?)(?:://|%3A%2F%2F|:\\/\\/)[^\s\"'<>`]{3,8000}")
INNER = re.compile(r"(?<![\w:/.])/[\w.~%/-]{0,500}\?[^\s\"'<>`]{3,8000}")  # `/go?token=…`
USERINFO = re.compile(r"(?i)^((?:https?|wss?)://)([^/@\s:?#]{1,200}):([^/@\s?#]{1,200})@")
PAIR = re.compile(r"(?<=[?&#;])([^=&#?;\s]{1,200})=([^&#\s\"'<>]{1,16000})")
PATH = re.compile(r"(?i)(/(?:[\w-]{0,30}(?:reset|verify|verification|confirm|activate|invite|invitation|magic|token|unsubscribe|share|shared|recover)[\w-]{0,30})/)([A-Za-z0-9_.~%-]{16,2000})(?=[/?#]|$)")
SAID = re.compile(r"(?<![\w-])([\"']?)([A-Za-z_][\w-]{1,50})\1\s{0,3}[:=]\s{0,3}([\"'])([^\"'\s<>\\]{8,6000})\3")
INPUT = re.compile(r"(?i)<(?:input|meta)\b[^<>]{0,1500}>")
ATTR = re.compile(r"(?i)\b(name|value|content|id|property)\s{0,3}=\s{0,3}(?:\"([^\"<>]{0,6000})\"|'([^'<>]{0,6000})'|([^\s\"'<>]{1,6000}))")
JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,6000}\.(?:eyJ[A-Za-z0-9_-]{8,16000}\.[A-Za-z0-9_-]{0,3000}|[A-Za-z0-9_-]{0,2000}\.[A-Za-z0-9_-]{8,200}\.[A-Za-z0-9_-]{8,16000}\.[A-Za-z0-9_-]{8,200})")
KEYS = [re.compile(s.pattern) for s in SHAPES if s.key not in ("jwt", "google-json", "private") and s.level]
PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]{2,12} ){0,2}PRIVATE KEY-----[A-Za-z0-9+/=\s\\]{20,20000}")
MAIL = re.compile(r"(?<![\w.+%-])(?!REDACTED-)[\w.+-]{1,64}(?:@|%40|\\u0040)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,4}\.[A-Za-z]{2,24}(?![\w@-])")
NOT_MAIL = re.compile(r"(?i)\.(?:png|jpe?g|gif|svg|webp|js|css|ico|woff2?|map)$|^(?:u00|\d+x\.)")
PHONE = re.compile(r"(?<![\w.-])(?:(?:\+|%2B)82[ -]?|0)1[016789]([ -]?)\d{3,4}\1\d{4}(?![\w.-])")
RRN = re.compile(r"(?<![\w.-])\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[1-8]\d{6}(?![\w.-])")
CARDS = re.compile(r"(?<![\w.-])[3-6]\d{3}([ -])\d{4}\1\d{4}\1\d{4}(?![\w.-])")
CODE_KIND = re.compile(r"(?i)javascript|ecmascript|css|wasm|font")
TEXT_KIND = re.compile(r"(?i)^text/|json|xml|javascript|ecmascript|x-www-form-urlencoded|graphql|yaml|csv")


@dataclass
class Hit:
    kind: str
    name: str  # 쿠키나 칸의 이름
    place: str
    entry: int
    host: str
    tag: str
    extra: dict = field(default_factory=dict)  # 언제 끝나는지 따위


def random_like(value) -> bool:
    """낱말이나 문장이 아니라 지어낸 값처럼 보이는지."""
    if len(value) < 8 or re.search(r"\s", value):
        return False
    return bool(re.search(r"\d", value)) or len(value) >= 20 and bool(re.search(r"[a-z]", value)) and bool(re.search(r"[A-Z]", value))


class Cleaner:
    def __init__(self, bodies=True, person=True):
        self.bodies, self.person = bodies, person
        self.tags, self.hits, self.count = {}, [], {}
        self.entry, self.host, self.dropped = 0, "", 0

    def hide(self, kind, value, name, place, **extra):
        """값을 이름표로 바꾼다. 앞에서 가린 값이면 그대로 둔다."""
        if TAG.fullmatch(value) or SMALL.fullmatch(value):
            return value
        plain = urllib.parse.unquote(value)
        tag = self.tags.get(value) or self.tags.get(plain)
        if not tag:
            self.count[kind] = self.count.get(kind, 0) + 1
            tag = f"REDACTED-{kind}-{self.count[kind]}"
        self.tags[value] = self.tags[plain] = tag
        if len(self.hits) < 100_000:
            self.hits.append(Hit(kind, name[:80], place, self.entry, self.host, tag, {**self.told(plain), **extra}))
        return tag

    @staticmethod
    def told(value):
        """JWT라면 끝나는 때."""
        m = JWT.search(value)
        if not m:
            return {}
        try:
            part = m[0].split(".")[1]
            body = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            return {"jwt": True, **({"until": float(body["exp"])} if isinstance(body.get("exp"), (int, float)) and not isinstance(body["exp"], bool) and 0 < body["exp"] < 1e11 else {})}
        except (ValueError, KeyError, AttributeError, binascii.Error, RecursionError):
            return {"jwt": True}

    def kind_of(self, name, value, sent):
        """이 이름의 칸에 든 값이 비밀이면 그 종류. sent: 내가 보낸 값인지."""
        flat = flat_key(name[:200])
        if SAFE_NAME.search(flat) or not value or SMALL.fullmatch(value):
            return ""
        if CARD.search(flat) and re.search(r"\d{6}|\d{4}[ -]\d", value):
            return "CARD"
        if PASSWORD.search(flat) and (sent or random_like(value)):
            return "PASSWORD"
        if TOKEN.search(flat) and (len(value) >= 6 if sent else random_like(value)) and not value.startswith(("http://", "https://", "/")) and not re.fullmatch(r"\d{1,9}", value):
            return "TOKEN"
        return ""

    # 글 속의 비밀 값 -----------------------------------------------------
    def text(self, value, place, code=False):
        """어떤 글에서나: 주소, JWT, 서비스의 열쇠, 사람의 정보."""
        if len(value) < 6:
            return value
        if "://" in value or "%3A%2F%2F" in value or ":\\/\\/" in value:
            value = URL.sub(lambda m: self.url(m[0], place), value)
        if "?" in value and not code:
            value = INNER.sub(lambda m: self.url(m[0], place), value)
        if "eyJ" in value:
            value = JWT.sub(lambda m: self.hide("TOKEN", m[0], "JWT", place), value)
        if "PRIVATE KEY-----" in value:
            value = PEM.sub(lambda m: self.hide("KEY", m[0], "비밀 열쇠(PEM)", place), value)
        for shape in KEYS:
            value = shape.sub(lambda m: self.part(m, place), value)
        if self.person and not code:
            if "@" in value or "%40" in value or "u0040" in value:
                value = MAIL.sub(lambda m: m[0] if NOT_MAIL.search(m[0]) else self.hide("EMAIL", m[0], "메일 주소", place), value)
            value = PHONE.sub(lambda m: self.hide("PHONE", m[0], "전화번호", place), value)
            value = RRN.sub(lambda m: self.hide("RRN", m[0], "주민등록번호", place), value)
            value = CARDS.sub(lambda m: self.hide("CARD", m[0], "카드 번호", place), value)
        return value

    def part(self, m, place):
        found = next((v for v in m.groupdict().values() if v), "") if m.groupdict() else ""
        secret = found or m[0]
        name = next((s.name for s in SHAPES if s.pattern == m.re.pattern), "서비스의 열쇠")
        return m[0].replace(secret, self.hide("KEY", secret, name, place))

    def url(self, value, place, deep=0):
        """주소: 물음표 뒤의 값, 주소에 적은 비밀번호, 재설정 링크의 끝."""
        if value[:6].lower().startswith(("http%3", "https%", "ws%3a", "wss%3")):
            plain = urllib.parse.unquote(value)
            done = self.url(plain, place, deep + 1) if deep < 3 else plain
            return value if done == plain else urllib.parse.quote(done, safe="")
        value = USERINFO.sub(lambda m: f"{m[1]}{m[2]}:{self.hide('PASSWORD', m[3], '주소에 적은 비밀번호', place)}@", value)
        value = PATH.sub(lambda m: m[1] + (self.hide("TOKEN", m[2], "주소의 경로", place) if random_like(m[2]) else m[2]), value)
        return PAIR.sub(lambda m: m[1] + "=" + self.sent(urllib.parse.unquote_plus(m[1]), m[2], place, deep), value)

    def sent(self, name, raw, place, deep=0):
        """`이름=값`의 값. raw는 주소에 쓰는 모양(퍼센트로 바꾼 것) 그대로."""
        plain = urllib.parse.unquote_plus(raw)
        kind = self.kind_of(name, plain, True)
        if not kind and place.startswith("주소") and ONLY_URL.match(flat_key(name[:200])) and random_like(plain) and len(plain) >= 12:
            kind = "TOKEN"
        if kind:
            tag = self.hide(kind, raw, name, place)
            if tag != raw:
                self.tags.setdefault(plain, tag)
            return tag
        done = self.url(plain, place, deep + 1) if deep < 3 and re.match(r"(?i)https?://|/[^\s]{0,2000}\?", plain) else plain
        done = self.text(done, place) if deep < 3 else done
        return raw if done == plain else urllib.parse.quote(done, safe="/:")

    def body(self, value, mime, place, sent=False, deep=0):
        """요청과 응답의 본문, 웹소켓으로 오간 글."""
        start = value.lstrip("\ufeff \t\r\n")[:1]
        if start and start in "{[" and deep < 5 and not CODE_KIND.search(mime):
            try:
                read = json.loads(value.lstrip("\ufeff"))
            except (ValueError, RecursionError):
                read = None
            if isinstance(read, (dict, list)):
                done = self.tree(read, place, sent, deep)
                return json.dumps(done, ensure_ascii=False) if done != read else value
        if "x-www-form-urlencoded" in mime or sent and re.fullmatch(r"[\w.%\[\]+-]{1,200}=[^\s]{0,200000}", value) and not start == "<":
            value = re.sub(r"(^|&)([^=&]{1,300})=([^&]{1,200000})", lambda m: f"{m[1]}{m[2]}={self.sent(urllib.parse.unquote_plus(m[2]), m[3], place)}", value)
            return self.text(value, place)
        if "form-data" in mime or 'form-data; name="' in value[:2000]:
            value = re.sub(r'(form-data; name="([^"\r\n]{1,200})"\r?\n(?:[^\r\n]{1,300}\r?\n){0,3}\r?\n)([^\r\n]{1,20000})(?=\r?\n--)',
                           lambda m: m[1] + (self.hide(kind, m[3], m[2], place) if (kind := self.kind_of(m[2], m[3], True)) else m[3]), value)
        code = bool(CODE_KIND.search(mime))
        if not code:
            value = INPUT.sub(lambda m: self.field(m[0], place), value)
            value = SAID.sub(lambda m: m[0].replace(m[4], self.hide(kind, m[4], m[2], place)) if (kind := self.kind_of(m[2], m[4], False)) else m[0], value)
        return self.text(value, place, code)

    def field(self, tag, place):
        """`<input name=csrf value=…>`와 `<meta name=csrf-token content=…>`"""
        cells = {m[1].lower(): m[2] or m[3] or m[4] or "" for m in ATTR.finditer(tag)}
        name, value = cells.get("name") or cells.get("property") or cells.get("id") or "", cells.get("value") or cells.get("content") or ""
        kind = self.kind_of(name, value, False) if name and value else ""
        return tag.replace(value, self.hide(kind, value, name, place)) if kind else tag

    def tree(self, node, place, sent, deep, level=0):
        if level > DEEP:
            return None  # 이보다 깊은 것은 살펴볼 수 없어 뺀다
        if isinstance(node, list):
            return [self.tree(v, place, sent, deep, level + 1) for v in node]
        if not isinstance(node, dict):
            return self.body(node, "", place, False, deep + 1) if isinstance(node, str) else node
        out = {}
        for name, value in node.items():
            if isinstance(value, (str, int)) and not isinstance(value, bool) and (kind := self.kind_of(name, str(value), sent)):
                out[name] = self.hide(kind, str(value), name, place)
            else:
                out[name] = self.tree(value, place, sent, deep, level + 1)
        # {"name": "password", "value": "…"}처럼 이름과 값을 나눠 적은 것
        name, value = out.get("name"), out.get("value")
        if isinstance(name, str) and isinstance(value, str) and (kind := self.kind_of(name, value, sent)):
            out["value"] = self.hide(kind, value, name, place)
        return out

    # HAR의 칸 ------------------------------------------------------------
    def cookies(self, text, place):
        """`a=1; b=2`"""
        return re.sub(r"(^|[;,]\s{0,5})([^=;,\s]{1,300})=([^;]{1,16000})", lambda m: f"{m[1]}{m[2]}={self.hide('COOKIE', m[3], m[2], place)}", text)

    def header(self, name, value, sent):
        flat, side = flat_key(name[:200]), "요청 헤더" if sent else "응답 헤더"
        if flat == "cookie":
            return self.cookies(value, "Cookie 헤더")
        if flat == "set_cookie":
            return "\n".join(re.sub(r"^([^=;]{1,300})=([^;]{1,16000})", lambda m: f"{m[1]}={self.hide('COOKIE', m[2], m[1], 'Set-Cookie 헤더')}", row) for row in value.split("\n"))
        if flat in ("authorization", "proxy_authorization"):
            head, _, rest = value.partition(" ")
            return f"{head} {self.hide('PASSWORD' if head.lower() == 'basic' else 'TOKEN', rest, name, side)}" if rest else self.hide("TOKEN", value, name, side)
        if HEADER.match(flat) and flat != "sec_websocket_protocol" and not SAFE_NAME.search(flat) and len(value) >= 6 or flat == "sec_websocket_protocol" and len(value) > 40:
            return self.hide("TOKEN", value, name, side)
        if flat in LINKS:
            done = self.url(value, "주소(" + name[:40] + " 헤더)") if value[:1] == "/" else value
            return self.text(done, "주소(" + name[:40] + " 헤더)")
        return self.text(value, side)

    def pairs(self, rows, act):
        if not isinstance(rows, list):
            return rows
        out = []
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("value"), str):
                row = {**row, "value": act(str(row.get("name") or ""), row["value"])}
            out.append({k: self.text(v, "그 밖의 칸") if isinstance(v, str) and k not in ("name", "value") else v for k, v in row.items()} if isinstance(row, dict) else row)
        return out

    def rest(self, node, level=0):
        """이름을 정해 두지 않은 칸. 글이면 주소와 토큰만 찾는다."""
        if level > DEEP:
            return None
        if isinstance(node, dict):
            return {k: self.rest(v, level + 1) for k, v in node.items()}
        if isinstance(node, list):
            return [self.rest(v, level + 1) for v in node]
        return self.text(self.url(node, "주소") if re.match(r"(?i)https?://", node) else node, "그 밖의 칸") if isinstance(node, str) else node

    def request(self, node):
        out = {}
        for key, value in node.items():
            if key == "url" and isinstance(value, str):
                out[key] = self.text(self.url(value, "주소"), "주소")
            elif key == "headers":
                out[key] = self.pairs(value, lambda n, v: self.header(n, v, True))
            elif key == "cookies":
                out[key] = self.pairs(value, lambda n, v: self.hide("COOKIE", v, n, "Cookie 헤더"))
            elif key == "queryString":
                out[key] = self.pairs(value, lambda n, v: self.sent(n, v, "주소") if "%" in v else urllib.parse.unquote_plus(self.sent(n, urllib.parse.quote(v, safe=""), "주소")))
            elif key == "postData" and isinstance(value, dict):
                mime = str(value.get("mimeType") or "")
                got = {k: v for k, v in value.items() if k not in ("text", "params")}
                got = self.rest(got)
                if isinstance(value.get("text"), str):
                    got["text"] = self.body(value["text"], mime, "보낸 내용", True)
                if "params" in value:
                    got["params"] = self.pairs(value["params"], lambda n, v: self.hide(kind, v, n, "보낸 내용") if (kind := self.kind_of(n, v, True)) else self.text(v, "보낸 내용"))
                out[key] = got
            else:
                out[key] = self.rest(value)
        return out

    def response(self, node):
        out = {}
        for key, value in node.items():
            if key == "headers":
                out[key] = self.pairs(value, lambda n, v: self.header(n, v, False))
            elif key == "cookies":
                out[key] = self.pairs(value, lambda n, v: self.hide("COOKIE", v, n, "Set-Cookie 헤더"))
            elif key == "redirectURL" and isinstance(value, str):
                out[key] = self.text(self.url(value, "주소"), "주소")
            elif key == "content" and isinstance(value, dict):
                out[key] = self.content(value)
            else:
                out[key] = self.rest(value)
        return out

    def content(self, node):
        out = self.rest({k: v for k, v in node.items() if k not in ("text", "encoding")})
        text, mime = node.get("text"), str(node.get("mimeType") or "")
        if not isinstance(text, str) or not text:
            return out if text is None else {**out, "text": ""}
        if node.get("encoding") == "base64":
            try:
                raw = base64.b64decode(text)
                text = raw.decode() if TEXT_KIND.search(mime) or b"\0" not in raw[:2000] else None
            except (ValueError, binascii.Error):
                text = None
        if text is None or not self.bodies and not CODE_KIND.search(mime):
            if text:
                self.body(text, mime, "받은 내용")  # 뺄 내용이라도 비밀 값은 다른 곳에서 가리려고 찾아 둔다
            self.dropped += 1
            return {**out, "text": "", "comment": "내용을 뺐습니다"}
        return {**out, "text": self.body(text, mime, "받은 내용")}

    def one(self, node):
        out = {}
        for key, value in node.items():
            if key in ("request", "response") and isinstance(value, dict):
                out[key] = getattr(self, key)(value)
            elif key in ("_webSocketMessages", "_eventSourceMessages") and isinstance(value, list):
                out[key] = [{k: self.body(v, "", "웹소켓과 서버가 보낸 소식", m.get("type") == "send") if k == "data" and isinstance(v, str) else self.rest(v) for k, v in m.items()} if isinstance(m, dict) else m for m in value[:20_000]]
            else:
                out[key] = self.rest(value)
        return out

    def everywhere(self, har):
        """찾은 값이 다른 이름으로 또 적힌 곳까지. 글을 모두 이어 한꺼번에 바꾸고 다시 나눈다."""
        forms = {}
        for value, tag in self.tags.items():
            if len(value) >= 8 and (random_like(value) or not re.fullmatch(r"[A-Za-z가-힣_-]{1,40}|\d{1,9}", value)):
                once = json.dumps(value, ensure_ascii=False)[1:-1]
                for form in (value, once, json.dumps(once, ensure_ascii=False)[1:-1], json.dumps(value)[1:-1], html.escape(value), urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value), urllib.parse.quote(value)):
                    forms[form] = tag
        words = []
        listed(har, lambda v: words.append(v.replace("\0", "\ufffd")))
        text = "\0".join(words)
        for form in sorted(forms, key=len, reverse=True):
            if form in text:
                text = text.replace(form, forms[form])
        words = iter(text.split("\0"))
        return listed(har, lambda _v: next(words))


def listed(node, act):
    """글자로 된 값을 차례로 act가 준 것으로 바꾼 사본."""
    if isinstance(node, dict):
        return {k: listed(v, act) for k, v in node.items()}
    if isinstance(node, list):
        return [listed(v, act) for v in node]
    return act(node) if isinstance(node, str) else node


def read_har(text) -> dict:
    try:
        har = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        raise ValueError(NOT_HAR) from None
    log = har.get("log") if isinstance(har, dict) else None
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise ValueError(NOT_HAR)
    if len(log["entries"]) > MOST_ENTRIES:
        raise ValueError(f"요청이 {MOST_ENTRIES:,}개를 넘습니다. 문제가 생기는 곳만 짧게 다시 저장해 주세요.")
    return har


def host_of(entry):
    try:
        return urllib.parse.urlsplit(entry["request"]["url"]).hostname or "(모름)"
    except (KeyError, TypeError, ValueError, AttributeError):
        return "(모름)"


def clean_har(text, bodies=True, person=True) -> tuple[str, Cleaner]:
    """(가린 HAR, 무엇을 찾았는지)"""
    har, work = read_har(text), Cleaner(bodies, person)
    log = {}
    entries = []
    for no, entry in enumerate(har["log"]["entries"], 1):
        work.entry, work.host = no, host_of(entry)[:120]
        entries.append(work.one(entry) if isinstance(entry, dict) else None)
    work.entry, work.host = 0, ""
    for key, value in har["log"].items():
        log[key] = entries if key == "entries" else work.rest(value)
    out = {**{k: work.rest(v) for k, v in har.items() if k != "log"}, "log": log}
    try:
        return json.dumps(work.everywhere(out), ensure_ascii=False, indent=1), work
    except RecursionError:
        raise ValueError(NOT_HAR) from None
