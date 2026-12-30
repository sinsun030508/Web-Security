"""패스키(WebAuthn) 살펴보기: 등록과 로그인 때 서버와 브라우저가 주고받는 JSON을 풀고, 서버가 확인해야 할 것을 대신 확인해 본다.

넣은 값은 저장하지 않고 어디로도 보내지 않는다.
"""

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

MAX_TEXT, MAX_ITEMS = 2_000_000, 200
HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
KINDS = {"create": "등록을 시작하는 옵션", "get": "로그인을 시작하는 옵션", "made": "등록의 답", "signed": "로그인의 답"}
ALGS = {-7: "ES256", -8: "EdDSA", -9: "ESP256", -19: "Ed25519", -35: "ES384", -36: "ES512", -37: "PS256", -38: "PS384", -39: "PS512", -47: "ES256K", -48: "ML-DSA-44", -49: "ML-DSA-65", -50: "ML-DSA-87", -257: "RS256", -258: "RS384", -259: "RS512", -65535: "RS1"}
HASHES = {-7: hashes.SHA256, -9: hashes.SHA256, -35: hashes.SHA384, -36: hashes.SHA512, -37: hashes.SHA256, -38: hashes.SHA384, -39: hashes.SHA512, -47: hashes.SHA256, -257: hashes.SHA256, -258: hashes.SHA384, -259: hashes.SHA512, -65535: hashes.SHA1}
CURVES = {1: ec.SECP256R1, 2: ec.SECP384R1, 3: ec.SECP521R1, 8: ec.SECP256K1}
FLAGS = [(0x01, "UP", "사람이 눌렀음"), (0x04, "UV", "지문·얼굴·PIN으로 본인을 확인함"), (0x08, "BE", "다른 기기로 옮겨질 수 있는 패스키"), (0x10, "BS", "지금 다른 기기와 나누어 가짐"), (0x40, "AT", "새 공개 열쇠가 들어 있음"), (0x80, "ED", "덧붙인 값이 있음")]
LOCAL = re.compile(r"localhost|(?:[\w-]{1,63}\.){1,8}localhost", re.I)
HOST = re.compile(r"(?=.{1,253}\Z)[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_-]{1,63}){0,20}", re.I)
PERSON = re.compile(r"[^@\s]{1,100}@[^@\s]{1,100}\.\w{2,20}|\+?\d[\d -]{7,17}\d")


@dataclass
class Item:
    kind: str
    no: int
    data: dict
    rows: list = field(default_factory=list)  # (이름, 값)
    challenge: bytes | None = None
    ident: bytes | None = None
    client: dict = field(default_factory=dict)
    auth: dict = field(default_factory=dict)
    host: str = ""
    ask: object = None  # 이 답이 맞는 옵션


@dataclass
class Looked:
    items: list
    findings: list
    notes: list


# ---- 값 읽기 ----

def raw(value):
    """base64url, base64, 숫자 목록, Node의 Buffer를 바이트로. 아니면 None."""
    if isinstance(value, dict):
        value = value.get("data") if value.get("type") == "Buffer" else [value[k] for k in sorted(value, key=int)] if value and all(re.fullmatch(r"[0-9]{1,6}", k) for k in value) else None
    if isinstance(value, list):
        return bytes(value) if len(value) < 100_000 and all(type(v) is int and 0 <= v < 256 for v in value) else None
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9+/_-]*={0,2}", value.strip()):
        return None
    text = value.strip().rstrip("=").replace("+", "-").replace("/", "_")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)) if len(text) % 4 != 1 else None


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class Cbor:
    """패스키가 쓰는 만큼만 읽는 CBOR."""

    def __init__(self, data, at=0):
        self.data, self.at = data, at

    def take(self, size):
        if size > len(self.data) - self.at:
            raise ValueError("값이 중간에 끊겼습니다")
        self.at += size
        return self.data[self.at - size:self.at]

    def read(self, deep=0):
        if deep > 16:
            raise ValueError("너무 깊게 겹쳐 있습니다")
        first = self.take(1)[0]
        kind, size = first >> 5, first & 31
        if 24 <= size <= 27:
            packed = self.take(1 << size - 24)
            if kind == 7 and size > 24:
                return packed.hex()  # 소수. 패스키에서는 쓰지 않아 그대로 둔다
            size = int.from_bytes(packed, "big")
        elif size > 27:
            raise ValueError("패스키가 쓰지 않는 CBOR 모양입니다")
        if kind == 0:
            return size
        if kind == 1:
            return -1 - size
        if kind == 2:
            return self.take(size)
        if kind == 3:
            return self.take(size).decode("utf-8", "replace")
        if kind in (4, 5) and size > len(self.data):
            raise ValueError("값이 중간에 끊겼습니다")
        if kind == 4:
            return [self.read(deep + 1) for _ in range(size)]
        if kind == 5:
            out = {}
            for _ in range(size):
                key = self.read(deep + 1)
                if isinstance(key, (list, dict)):
                    raise ValueError("이름을 읽을 수 없습니다")
                out[key] = self.read(deep + 1)
            return out
        return self.read(deep + 1) if kind == 6 else {20: False, 21: True}.get(size)


def read_auth(data):
    """authenticatorData: 사이트의 해시 32, 표시 1, 횟수 4, 그리고 새 열쇠."""
    if data is None or len(data) < 37:
        raise ValueError("authenticatorData가 37바이트보다 짧습니다")
    out = {"rp": data[:32], "flags": data[32], "count": int.from_bytes(data[33:37], "big"), "raw": data}
    if data[32] & 0x40:
        if len(data) < 55:
            raise ValueError("새 열쇠가 들어 있다는데 값이 없습니다")
        size = int.from_bytes(data[53:55], "big")
        reader = Cbor(data, 55 + size)
        out |= {"aaguid": data[37:53].hex(), "ident": data[55:55 + size], "key": reader.read()}
        if not isinstance(out["key"], dict):
            raise ValueError("공개 열쇠를 읽을 수 없습니다")
    return out


def load_key(key):
    """COSE 열쇠를 cryptography의 공개 열쇠로. 모르는 종류면 None."""
    try:
        if key.get(1) == 2 and key.get(-1) in CURVES:
            return ec.EllipticCurvePublicNumbers(int.from_bytes(key[-2], "big"), int.from_bytes(key[-3], "big"), CURVES[key[-1]]()).public_key()
        if key.get(1) == 3:
            return rsa.RSAPublicNumbers(int.from_bytes(key[-2], "big"), int.from_bytes(key[-1], "big")).public_key()
        if key.get(1) == 1 and key.get(-1) == 6:
            return ed25519.Ed25519PublicKey.from_public_bytes(key[-2])
    except (KeyError, TypeError, ValueError, UnsupportedAlgorithm):
        pass
    return None


def verify(key, alg, signature, data):
    """True, False. 확인할 수 없는 종류면 None."""
    public = load_key(key)
    if public is None or not signature:
        return None
    try:
        if isinstance(public, ed25519.Ed25519PublicKey):
            public.verify(signature, data)
        elif alg not in HASHES:
            return None
        elif isinstance(public, rsa.RSAPublicKey):
            way = HASHES[alg]()
            public.verify(signature, data, padding.PSS(padding.MGF1(way), way.digest_size) if alg in (-37, -38, -39) else padding.PKCS1v15(), way)
        else:
            public.verify(signature, data, ec.ECDSA(HASHES[alg]()))
    except InvalidSignature:
        return False
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None
    return True


def kind_of_part(data):
    inside = data.get("response")
    if isinstance(inside, dict) and "clientDataJSON" in inside:
        return "made" if "attestationObject" in inside else "signed" if "authenticatorData" in inside else ""
    if "challenge" in data:
        if isinstance(data.get("rp"), dict) or "pubKeyCredParams" in data:
            return "create"
        if {"rpId", "allowCredentials", "userVerification"} & set(data):
            return "get"
    return ""


def find_parts(node, deep=0):
    """겉에 무엇이 싸여 있든 네 가지를 찾아 차례로 낸다."""
    if isinstance(node, dict):
        if kind := kind_of_part(node):
            yield kind, node
            return
    if deep < 12 and isinstance(node, (dict, list)):
        for inner in node.values() if isinstance(node, dict) else node:
            yield from find_parts(inner, deep + 1)


def read_all(text):
    decoder, at, out = json.JSONDecoder(), 0, []
    starts = re.compile(r"[{\[]")
    tries = 0
    while (m := starts.search(text, at)) and len(out) < MAX_ITEMS and tries < 300:
        tries += 1
        try:
            node, at = decoder.raw_decode(text, m.start())
        except (ValueError, RecursionError):
            at = m.start() + 1
            continue
        out += [Item(kind, 0, data) for kind, data in find_parts(node)]
    out = out[:MAX_ITEMS]
    for no, item in enumerate(out, 1):
        item.no = no
    return out


# ---- 살펴보기 ----

def safe(value, size=160):
    """사람을 알아볼 수 있는 값은 가린다."""
    text = str(value)[:2000]
    return clean(PERSON.sub(lambda m: m[0][:1] + "***", text), size)


def under(host, parent):
    return host == parent or host.endswith("." + parent)


def text_in(data):
    """바이트가 사람이 읽는 글이면 그 글."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return ""
    return text if len(text) >= 4 and text.isprintable() else ""


class Look:
    def __init__(self, items):
        self.items, self.found, self.notes = items, {}, []
        self.keys, self.counts, self.asked, self.homes = {}, {}, [], {}

    def tell(self, severity, title, item, proof, why, fix, good=""):
        found = self.found.setdefault((severity, title), Finding(severity, title, [], why, fix, good))
        if len(found.proof) < 12:
            found.proof.append(f"{item.no}번 {KINDS[item.kind]}  {proof}")

    def look(self):
        for item in self.items:
            if item.kind in ("create", "get"):
                self.options(item)
                self.asked.append(item)
            else:
                self.answer(item)
        self.repeated()
        return [f for _k, f in sorted(self.found.items(), key=lambda kv: SEVERITY_ORDER.index(kv[0][0]))]

    def options(self, item):
        data, rp = item.data, item.data.get("rp") if isinstance(item.data.get("rp"), dict) else {}
        item.challenge = raw(data.get("challenge"))
        item.host = str(rp.get("id") or data.get("rpId") or "")
        picked = data.get("authenticatorSelection") if isinstance(data.get("authenticatorSelection"), dict) else {}
        want = str((picked if item.kind == "create" else data).get("userVerification") or "")
        item.rows.append(("사이트(rpId)", safe(item.host) or "적지 않음(페이지의 도메인을 씀)"))
        self.challenge(item)
        item.rows.append(("본인 확인", {"required": "꼭 함", "preferred": "되면 함", "discouraged": "하지 않음"}.get(want, "적지 않음(되면 함)")))
        host = item.host.lower()
        if host and not HOST.fullmatch(host):
            self.tell(MIDDLE, "rpId가 도메인이 아님", item, f"rpId: {safe(host)}", "rpId에는 `https://`, 포트, 경로 없이 도메인만 적습니다. 브라우저가 거절해 아무도 등록하지 못합니다.", "도메인만 적습니다.", '"rpId": "shop.example"')
        elif re.fullmatch(r"[\d.]+", host):
            self.tell(MIDDLE, "rpId가 도메인이 아님", item, f"rpId: {safe(host)}", "숫자 주소로는 패스키를 만들 수 없습니다.", "도메인을 쓰고, 내 컴퓨터에서 시험할 때는 `localhost`로 엽니다.")
        if want == "discouraged":
            self.tell(MIDDLE, "본인 확인을 하지 않게 함", item, "userVerification: discouraged", "기기를 주운 사람이 지문이나 PIN 없이 누르기만 해도 답이 만들어집니다. 비밀번호를 함께 묻는 두 번째 확인으로 쓸 때만 괜찮습니다.", "패스키만으로 로그인시키면 `required`로 적고, 서버에서도 UV 표시를 확인합니다.", '"userVerification": "required"')
        if item.kind == "create":
            self.creating(item, data)
        else:
            allowed = data.get("allowCredentials") if isinstance(data.get("allowCredentials"), list) else []
            item.rows.append(("고를 수 있는 패스키", f"{len(allowed)}개를 정해 줌" if allowed else "정해 주지 않음(기기가 고르게 함)"))
            if allowed:
                self.notes.append(f"{item.no}번은 고를 패스키를 먼저 알려 줍니다. 로그인하기 전에 아이디만 넣어도 이 목록이 온다면, 목록이 비었는지로 가입한 사람인지 알 수 있습니다. 없는 아이디에도 지어낸 목록을 주거나, 목록 없이 묻습니다.")

    def challenge(self, item):
        got = item.challenge
        if got is None:
            item.rows.append(("challenge", "읽을 수 없음"))
            self.notes.append(f"{item.no}번의 challenge를 바이트로 읽지 못했습니다. base64url이 아니거나 값이 잘렸습니다.")
            return
        item.rows.append(("challenge", f"{len(got)}바이트"))
        said = text_in(got)
        if len(got) < 16:
            self.tell(HIGH, "challenge가 짧음", item, f"{len(got)}바이트", "challenge는 이번 한 번만 쓰는 무작위 값입니다. 짧으면 미리 받아 둔 답이 언젠가 다시 맞을 수 있습니다. 명세는 16바이트 이상을 쓰라고 합니다.", "서버에서 안전한 난수로 32바이트를 만듭니다.", "challenge = secrets.token_bytes(32)")
        elif len(set(got)) <= 4 or re.fullmatch(r"[0-9]{10,20}|[a-z]{4,20}[-_]?[a-z]{0,20}[-_]?[0-9]{0,20}", said):
            self.tell(HIGH, "challenge를 짐작할 수 있음", item, f"풀면 {safe(said) if said else '같은 바이트가 되풀이됨'}", "정해진 글이나 시각이면 공격자가 다음 값을 미리 알 수 있습니다. 잠깐 빌린 기기로 미래의 답을 받아 두었다가 나중에 씁니다.", "서버에서 안전한 난수로 만듭니다.", "challenge = secrets.token_bytes(32)")

    def creating(self, item, data):
        user = data.get("user") if isinstance(data.get("user"), dict) else {}
        ident, name = raw(user.get("id")), str(user.get("name") or "")
        said = text_in(ident) if ident else ""
        item.ident = ident
        item.rows.append(("계정", safe(name[:1] + "***") if name else "적지 않음"))
        if ident is not None and (PERSON.fullmatch(said) or said and said == name):
            self.tell(MIDDLE, "사용자 번호에 개인정보를 넣음", item, f"user.id를 풀면 {safe(said) if PERSON.fullmatch(said) else clean(said[:1], 4) + '***'}", "`user.id`는 기기에 저장되고, 로그인할 때 본인 확인 없이도 나올 수 있습니다. 명세는 이메일이나 아이디를 넣지 말라고 합니다.", "계정마다 무작위로 만든 64바이트 이하의 값을 씁니다.", "user_id = secrets.token_bytes(32)")
        algs = [p.get("alg") for p in data.get("pubKeyCredParams") or [] if isinstance(p, dict)] if isinstance(data.get("pubKeyCredParams"), list) else []
        algs = [a for a in algs if type(a) is int]
        item.rows.append(("받을 서명 방식", ", ".join(ALGS.get(a, str(a)) for a in algs[:12]) or "적지 않음(ES256, RS256)"))
        if -65535 in algs:
            self.tell(MIDDLE, "SHA-1 서명을 받음", item, "pubKeyCredParams: -65535 (RS1)", "SHA-1은 같은 해시가 나오는 두 글을 만들 수 있어, 서명에 쓰지 않습니다.", "ES256(-7), EdDSA(-8), RS256(-257)을 적습니다.")
        if algs and not {-7, -257} <= set(algs):
            missing = ", ".join(ALGS[a] for a in (-7, -257) if a not in algs)
            self.tell(LOW, "일부 기기는 등록할 수 없음", item, f"빠진 방식: {missing}", "아이폰과 안드로이드는 ES256을, 윈도우의 오래된 기기는 RS256을 씁니다. 둘을 모두 받지 않으면 등록이 실패하는 사람이 생깁니다.", "-7과 -257을 모두 적습니다.")
        if not data.get("excludeCredentials"):
            self.notes.append(f"{item.no}번에는 `excludeCredentials`가 비어 있습니다. 이미 패스키가 있는 계정이면 그 목록을 넣어야 같은 기기에 두 번 만들지 않습니다.")
        if data.get("attestation") in ("direct", "enterprise"):
            self.notes.append(f"{item.no}번은 기기의 제조사 증명까지 달라고 합니다. 정해진 보안 키만 받는 회사가 아니면 `none`으로 충분하고, 등록 화면에 묻는 창이 하나 더 뜹니다.")

    def answer(self, item):
        inside = item.data["response"]
        try:
            client = json.loads((raw(inside.get("clientDataJSON")) or b"").decode("utf-8-sig"))
        except (ValueError, RecursionError):
            client = None
        if not isinstance(client, dict):
            self.notes.append(f"{item.no}번의 clientDataJSON을 읽지 못했습니다. 값이 잘렸는지 보세요.")
            return
        item.client, item.challenge = client, raw(client.get("challenge"))
        origin = str(client.get("origin") or "")
        item.rows += [("한 일", {"webauthn.create": "등록", "webauthn.get": "로그인"}.get(str(client.get("type")), safe(client.get("type")))), ("답을 만든 곳(origin)", safe(origin))]
        try:
            if item.kind == "made":
                made = Cbor(raw(inside.get("attestationObject")) or b"").read()
                if not isinstance(made, dict):
                    raise ValueError("attestationObject가 묶음이 아닙니다")
                item.auth = read_auth(made.get("authData") if isinstance(made.get("authData"), bytes) else None)
                item.rows.append(("기기의 증명", {"none": "없음(none)"}.get(str(made.get("fmt")), safe(made.get("fmt")))))
            else:
                item.auth = read_auth(raw(inside.get("authenticatorData")))
        except ValueError as exc:
            self.notes.append(f"{item.no}번: {exc}.")
        want = "webauthn.create" if item.kind == "made" else "webauthn.get"
        if client.get("type") != want:
            self.tell(HIGH, "다른 일에 만든 답", item, f"type: {safe(client.get('type'))}, 있어야 할 값: {want}", "로그인의 답을 등록에, 등록의 답을 로그인에 내민 것입니다.", "서버가 `type`을 먼저 확인합니다.")
        self.matched(item)
        self.origin(item, origin)
        if item.auth:
            self.auth(item)

    def matched(self, item):
        """어느 옵션에 대한 답인지."""
        kind = "create" if item.kind == "made" else "get"
        before = [a for a in self.asked if a.kind == kind and a.challenge]
        item.rows.append(("challenge", f"{len(item.challenge)}바이트" if item.challenge is not None else "읽을 수 없음"))
        item.ask = next((a for a in before if a.challenge == item.challenge), None)
        if before and item.ask is None:
            self.tell(HIGH, "서버가 준 challenge가 아님", item, "앞에 넣은 옵션의 challenge와 다름", "예전에 받아 둔 답이거나 다른 로그인에서 가져온 답입니다. 서버가 이것을 받아들이면 한 번 엿본 답으로 계속 들어올 수 있습니다.", "서버가 세션에 적어 둔 challenge와 같은지 보고, 한 번 쓰면 지웁니다.")
        elif not before:
            self.notes.append(f"{item.no}번에 맞는 옵션을 함께 넣으면 challenge와 rpId까지 견줘 봅니다.")

    def origin(self, item, origin):
        try:
            parts = urlsplit(origin)
            host = (parts.hostname or "").lower()
        except ValueError:
            parts, host = urlsplit(""), ""
        if parts.scheme not in ("http", "https"):
            item.rows.append(("앱", "앱에서 만든 답으로 보임" if origin.startswith(("android:", "ios:")) else "웹 주소가 아님"))
            return
        if parts.scheme == "http" and not LOCAL.fullmatch(host):
            self.tell(HIGH, "https가 아닌 곳에서 만든 답", item, f"origin: {safe(origin)}", "브라우저는 https 페이지에서만 패스키를 씁니다. 진짜 브라우저가 만든 답이 아닐 수 있습니다.", "서버는 `https://`로 시작하는 정해진 주소만 받습니다.")
        rp = item.ask.host.lower() if item.ask and item.ask.host else ""
        if not rp and item.auth:  # 옵션이 없으면 주소의 앞을 하나씩 떼며 해시가 맞는 이름을 찾는다
            names = host.split(".")
            rp = next((n for n in (".".join(names[i:]) for i in range(min(len(names), 20))) if hashlib.sha256(n.encode()).digest() == item.auth["rp"]), "")
        item.host = rp
        if rp and not under(host, rp):
            self.tell(HIGH, "다른 사이트에서 만든 답", item, f"origin: {safe(origin)}, rpId: {safe(rp)}", "브라우저는 다른 도메인의 페이지가 우리 패스키를 부르지 못하게 막습니다. 그런데도 이런 답이 왔으면, `/.well-known/webauthn`에 적어 허용한 주소이거나 브라우저가 아닌 프로그램이 만든 답입니다.", "허용할 출처를 글자 그대로 적어 두고 견줍니다.", 'expected_origin="https://shop.example"')
        elif rp and host != rp:
            self.notes.append(f"{item.no}번은 {safe(host)}에서 {safe(rp)}의 패스키를 썼습니다. 이 도메인의 모든 하위 도메인이 같은 패스키를 부를 수 있으니, 서버는 로그인 화면이 있는 주소만 받아야 합니다.")
        if item.client.get("crossOrigin") is True:
            self.tell(MIDDLE, "다른 사이트의 틀 안에서 만든 답", item, f"crossOrigin: true{', topOrigin: ' + safe(item.client['topOrigin']) if item.client.get('topOrigin') else ''}", "우리 로그인 화면이 남의 페이지 안에 끼워져 있었습니다. 일부러 허용한 결제 화면 같은 곳이 아니면 이상한 일입니다.", "쓰지 않으면 `crossOrigin`이 true인 답을 거절하고, `frame-ancestors`로 끼워 넣기를 막습니다.", "Content-Security-Policy: frame-ancestors 'none'")

    def auth(self, item):
        auth, flags = item.auth, item.auth["flags"]
        item.rows += [("표시", ", ".join(f"{short}({said})" for bit, short, said in FLAGS if flags & bit) or "없음"), ("서명 횟수", str(auth["count"]))]
        rp = item.ask.host.lower() if item.ask else ""
        if rp and hashlib.sha256(rp.encode()).digest() != auth["rp"]:
            self.tell(HIGH, "다른 사이트의 패스키", item, f"rpIdHash가 {safe(rp)}의 해시와 다름", "다른 도메인에 등록한 패스키로 만든 답입니다.", "서버가 `rpIdHash`를 내 도메인의 SHA-256과 견줍니다.")
        if not flags & 1:
            self.tell(HIGH, "사람이 누르지 않은 답", item, "UP 표시가 없음", "기기를 만지지 않고 만든 답입니다. 악성 프로그램이 몰래 부른 것일 수 있습니다.", "UP이 없으면 거절합니다.")
        if not flags & 4:
            asked = self.wanted(item)
            self.tell(HIGH if asked == "required" else LOW, "본인을 확인하지 않은 답", item, f"UV 표시가 없음{', 옵션은 required' if asked == 'required' else ''}",
                      "지문이나 PIN을 묻지 않았습니다. 옵션에 `required`라고 적어도 그 말은 브라우저에 하는 부탁일 뿐이라, 서버가 표시를 보지 않으면 그대로 통과합니다. 비밀번호와 함께 쓰는 두 번째 확인이면 괜찮습니다.", "패스키만으로 로그인시키면 UV가 없는 답을 거절합니다.", "require_user_verification=True")
        if flags & 0x10 and not flags & 8:
            self.tell(MIDDLE, "맞지 않는 표시", item, "BS는 있는데 BE가 없음", "옮길 수 없는 패스키가 다른 기기에 있다고 말합니다. 명세는 이런 답을 거절하라고 합니다.", "쓰는 라이브러리를 새 판으로 올립니다.")
        ident = auth.get("ident") or raw(item.data.get("rawId")) or raw(item.data.get("id"))
        item.ident = ident
        if ident:
            item.rows.append(("패스키 번호", f"{b64(ident)[:8]}… ({len(ident)}바이트)"))
        if "key" in auth:
            alg = auth["key"].get(3)
            item.rows.append(("공개 열쇠", ALGS.get(alg, safe(alg)) if isinstance(alg, int) else "모름"))
            if ident in self.keys:
                self.notes.append(f"{item.no}번: 같은 번호의 패스키가 두 번 등록되었습니다. 이미 다른 계정에 있는 번호면 서버는 등록을 거절해야 합니다.")
            self.keys[ident] = auth["key"]
            self.counts[ident] = (item.no, auth["count"])
            self.homes[ident] = (item.no, str(item.client.get("origin")))
        elif ident:
            self.signed(item, ident)

    def wanted(self, item):
        if not item.ask:
            return ""
        data = item.ask.data
        return (data.get("authenticatorSelection") or {}).get("userVerification") if item.ask.kind == "create" and isinstance(data.get("authenticatorSelection"), dict) else data.get("userVerification")

    def signed(self, item, ident):
        inside, origin = item.data["response"], str(item.client.get("origin"))
        if ident in self.homes and self.homes[ident][1] != origin and origin.startswith("http"):
            no, home = self.homes[ident]
            self.tell(MIDDLE, "등록한 곳과 다른 주소에서 만든 답", item, f"{no}번 등록은 {safe(home)}, 여기는 {safe(origin)}", "패스키는 같은 도메인의 모든 하위 도메인에서 부를 수 있습니다. 버려진 하위 도메인이나 회원이 꾸미는 페이지를 빼앗은 사람은, 진짜 로그인 창을 띄워 답을 받아 내고 우리 서버에 넘길 수 있습니다. 서명은 진짜라서 맞습니다.", "로그인 화면이 있는 주소만 글자 그대로 적어 견줍니다. 쓰지 않는 하위 도메인은 DNS에서 지웁니다.", 'expected_origin="https://shop.example"')
        if ident in self.keys:
            key = self.keys[ident]
            good = verify(key, key.get(3), raw(inside.get("signature")), item.auth["raw"] + hashlib.sha256(raw(inside["clientDataJSON"])).digest())
            item.rows.append(("서명", {True: "앞에서 등록한 공개 열쇠로 확인됨", False: "맞지 않음", None: "확인할 수 없는 종류"}[good]))
            if good is False:
                self.tell(HIGH, "서명이 맞지 않음", item, f"패스키 {b64(ident)[:8]}…", "답이 도중에 바뀌었거나, 이 패스키를 갖지 않은 사람이 만든 답입니다.", "서명 확인은 직접 짜지 말고 라이브러리에 맡기고, 실패하면 거절합니다.")
        else:
            item.rows.append(("서명", "등록의 답을 함께 넣으면 확인합니다"))
        if item.ask and isinstance(allowed := item.ask.data.get("allowCredentials"), list) and allowed:
            if ident not in [raw(a.get("id")) for a in allowed if isinstance(a, dict)]:
                self.tell(HIGH, "정해 준 패스키가 아님", item, f"패스키 {b64(ident)[:8]}…", "이 계정의 것이라고 알려 준 목록에 없는 패스키입니다. 서버가 계정과 패스키를 따로 찾으면, 내 패스키로 남의 계정에 들어갈 수 있습니다.", "패스키 번호로 계정을 찾고, 로그인하려는 계정과 같은지 봅니다.")
        if ident in self.counts:
            no, before = self.counts[ident]
            now = item.auth["count"]
            if (before or now) and now <= before:
                self.tell(MIDDLE, "서명 횟수가 늘지 않음", item, f"{no}번에서 {before}, 여기서 {now}", "횟수를 세는 기기는 서명할 때마다 수가 커집니다. 그대로거나 줄었으면 같은 열쇠가 두 곳에 있거나, 예전 답을 다시 보낸 것입니다. 순서를 섞어 넣었어도 이렇게 보입니다.", "그 로그인을 멈추고 다른 방법으로 본인인지 확인합니다. 여러 기기가 나누는 패스키는 늘 0이라 이 확인이 듣지 않습니다.")
        self.counts[ident] = (item.no, item.auth["count"])

    def repeated(self):
        for kinds, title, why, fix in (
                (("create", "get"), "같은 challenge를 두 번 줌", "한 번 쓴 값을 다시 주면, 앞에서 엿본 답이 그대로 다시 통과합니다.", "옵션을 만들 때마다 새로 만들고, 답을 받으면 맞든 틀리든 지웁니다."),
                (("made", "signed"), "같은 challenge에 답이 두 번 옴", "답은 한 번만 받아야 합니다. 두 번째가 통과했다면 답을 다시 보내는 공격이 됩니다.", "답을 확인하기 전에 세션에서 challenge를 꺼내면서 지웁니다.")):
            seen = {}
            for item in self.items:
                if item.kind in kinds and item.challenge:
                    if item.challenge in seen:
                        self.tell(HIGH, title, item, f"{seen[item.challenge]}번과 같은 값", why, fix, 'challenge = session.pop("challenge", None)')
                    seen.setdefault(item.challenge, item.no)


def look_passkey(text):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 살펴볼 등록이나 로그인만 넣어 주세요.")
    items = read_all(text.replace("\ufeff", ""))
    if not items:
        raise ValueError("패스키의 옵션이나 답을 찾지 못했습니다. `challenge`가 든 옵션이나 `clientDataJSON`이 든 답을 JSON으로 넣어 주세요.")
    look = Look(items)
    findings = look.look()
    return Looked(items, findings, look.notes[:20])


def is_passkey(text):
    head = text[:200_000]
    if '"clientDataJSON"' not in head and not ('"challenge"' in head and ('"pubKeyCredParams"' in head or '"rpId"' in head or '"allowCredentials"' in head)):
        return False
    return bool(read_all(head))


# ---- 예제 ----

class Device:
    """예제를 만드는 가짜 기기. 열쇠는 켤 때마다 새로 만든다."""

    def __init__(self, host, ident):
        self.key, self.host, self.ident, self.count = ec.generate_private_key(ec.SECP256R1()), host, ident, 0

    def auth(self, flags, extra=b""):
        return hashlib.sha256(self.host.encode()).digest() + bytes([flags]) + self.count.to_bytes(4, "big") + extra

    def client(self, kind, challenge, origin):
        return json.dumps({"type": kind, "challenge": b64(challenge), "origin": origin, "crossOrigin": False}, separators=(",", ":")).encode()

    def make(self, challenge, origin, flags=0x45):
        point = self.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        cose = b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + point[1:33] + b"\x22\x58\x20" + point[33:]
        auth = self.auth(flags, bytes(16) + len(self.ident).to_bytes(2, "big") + self.ident + cose)
        made = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59" + len(auth).to_bytes(2, "big") + auth
        return self.answer({"clientDataJSON": b64(self.client("webauthn.create", challenge, origin)), "attestationObject": b64(made)})

    def sign(self, challenge, origin, flags=5, count=None):
        self.count = self.count + 1 if count is None else count
        client, auth = self.client("webauthn.get", challenge, origin), self.auth(flags)
        signature = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return self.answer({"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(signature)})

    def answer(self, inside):
        return {"id": b64(self.ident), "rawId": b64(self.ident), "type": "public-key", "response": inside, "clientExtensionResults": {}}


def sample():
    seed = [hashlib.sha256(f"lab passkey {n}".encode()).digest() for n in range(4)]
    device = Device("shop.example", seed[3])
    site = "https://shop.example"
    ask = {"challenge": b64(seed[1]), "rpId": "shop.example", "allowCredentials": [{"type": "public-key", "id": b64(seed[3])}], "userVerification": "required"}
    parts = [{"rp": {"id": "shop.example", "name": "책방"}, "user": {"id": b64(b"mina@shop.example"), "name": "mina@shop.example", "displayName": "mina"}, "challenge": b64(seed[0]),
              "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}], "authenticatorSelection": {"residentKey": "required", "userVerification": "required"}, "attestation": "none"},
             device.make(seed[0], site), ask, device.sign(seed[1], "https://event.shop.example", flags=1), device.sign(seed[1], site, count=1)]
    return "\n".join(json.dumps(p, ensure_ascii=False) for p in parts) + "\n"


def register(app):
    @app.route("/tools/passkey", methods=["GET", "POST"])
    def passkey_tool():
        looked = error = None
        text = sample() if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_passkey(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("passkey_tool.html", looked=looked, error=error, text=text, kinds=KINDS)
