"""인증서 살펴보기: HTTPS 인증서의 이름, 기간, 키, 이어진 순서를 쉬운 말로 보여 준다.

붙여 넣은 글이나 파일만 읽는다. 서버에 접속하지 않고, 개인 키가 들어 있어도 저장하거나 보여 주지 않는다.
"""

import datetime
import functools
import ipaddress
import re
import warnings
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID
from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.url_tool import readable, split_address

MAX_CERTS, MAX_INPUT = 20, 1_000_000
BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]{3,40})-----([^-]{1,200000})-----END \1-----")
# 공개 기관이 발급하는 서버 인증서의 최대 기간(CA/Browser Forum SC-081v3): 이 날부터 발급하면 이 일수까지
LIMITS = [(datetime.date(2029, 3, 15), 47), (datetime.date(2027, 3, 15), 100), (datetime.date(2026, 3, 15), 200), (datetime.date(2020, 9, 1), 398)]
INSIDE = re.compile(r"(?:\A|[.-])(?:admin|dev|develop|staging|stage|test|qa|internal|intranet|vpn|jenkins|gitlab|db|backup)[.-]|\.(?:local|internal|lan|corp)\Z", re.I)
OLD_HASH = {"md2", "md4", "md5", "sha1"}
USES = {ExtendedKeyUsageOID.SERVER_AUTH: "서버(HTTPS)", ExtendedKeyUsageOID.CLIENT_AUTH: "접속하는 쪽 확인", ExtendedKeyUsageOID.CODE_SIGNING: "프로그램 서명",
        ExtendedKeyUsageOID.EMAIL_PROTECTION: "메일 서명", ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE: "모든 용도"}


@dataclass
class Issue:
    severity: str
    title: str
    evidence: str
    why: str
    fix: str


@dataclass
class Card:
    title: str
    facts: list[tuple[str, str, str]] = field(default_factory=list)  # (이름, 값, 뜻)
    issues: list[Issue] = field(default_factory=list)

    def add(self, severity, title, evidence, why, fix):
        self.issues.append(Issue(severity, title, clean(str(evidence), 300), why, fix))


@dataclass
class Bundle:
    certs: list = field(default_factory=list)
    requests: list = field(default_factory=list)
    keys: list[bytes] = field(default_factory=list, repr=False)  # 짝을 맞춰 본 뒤 버린다
    broken: int = 0


def ask(read, default=None):
    """남이 만든 바이트라 라이브러리가 어떤 오류든 낼 수 있다. 못 읽은 칸만 비운다."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return read()
    except Exception:
        return default


def read_bundle(data: bytes) -> Bundle:
    found = Bundle()
    data = data[:MAX_INPUT]  # DER은 끝의 빈칸 바이트도 내용이라 다듬지 않는다
    blocks = [(m[1], m[0]) for m in BLOCK.finditer(data)]
    for kind, block in blocks:
        if kind in (b"CERTIFICATE", b"X509 CERTIFICATE"):
            cert = ask(lambda: x509.load_pem_x509_certificate(block.replace(b"X509 CERT", b"CERT")))
            found.certs += [cert] if cert else []
            found.broken += not cert
        elif kind == b"PKCS7":
            found.certs += ask(lambda: pkcs7.load_pem_pkcs7_certificates(block), [])
        elif kind.endswith(b"CERTIFICATE REQUEST"):
            asked = ask(lambda: x509.load_pem_x509_csr(block))
            found.requests += [asked] if asked else []
            found.broken += not asked
        elif kind.endswith(b"PRIVATE KEY"):
            found.keys.append(block)
    if not blocks and data[:1] == b"\x30":
        cert = ask(lambda: x509.load_der_x509_certificate(data))
        asked = None if cert else ask(lambda: x509.load_der_x509_csr(data))
        found.certs = [cert] if cert else ask(lambda: pkcs7.load_der_pkcs7_certificates(data), [])
        found.requests = [asked] if asked else []
        if not found.certs and not asked and ask(lambda: serialization.load_der_private_key(data, None)):
            found.keys.append(data)
    sound = [c for c in dict.fromkeys(found.certs) if ask(lambda: (c.subject, c.issuer, c.not_valid_before_utc, c.not_valid_after_utc))]
    found.broken += len(dict.fromkeys(found.certs)) - len(sound)
    found.certs = sound[:MAX_CERTS]
    found.requests = [r for r in found.requests if ask(lambda: r.subject)]
    return found


def name_of(name) -> str:
    """이름표에서 사람이 알아볼 부분."""
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        if got := ask(lambda oid=oid: name.get_attributes_for_oid(oid)):
            return clean(str(got[0].value), 100)
    return clean(ask(name.rfc4514_string, "") or "(이름 없음)", 100)


def extension(cert, oid):
    return ask(lambda: cert.extensions.get_extension_for_oid(oid).value)


def names_in(cert) -> list[str]:
    names = extension(cert, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    return [str(n.value) for n in names or [] if isinstance(n, (x509.DNSName, x509.IPAddress))]


def covers(names, host) -> bool:
    """브라우저처럼 이름이 맞는지 본다. *은 맨 앞 한 칸만 대신한다."""
    host = host.rstrip(".").lower()
    for name in names:
        name = name.rstrip(".").lower()
        if name == host:
            return True
        head, _, tail = name.partition(".")
        if head == "*" and tail.count(".") and host.partition(".")[2] == tail and host.partition(".")[0]:
            return True
    return False


def key_text(key) -> tuple[str, bool]:
    """(키의 종류와 세기, 약한지)"""
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}비트", key.key_size < 2048
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"타원곡선 {key.curve.name}", key.key_size < 224
    if "DSAPublic" in type(key).__name__:  # 라이브러리에서 곧 없어질 종류라 이름으로 알아본다
        return f"DSA {key.key_size}비트", True
    if isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return "Ed25519" if isinstance(key, ed25519.Ed25519PublicKey) else "Ed448", False
    return "알 수 없는 키", False


def public_bytes(key):
    return ask(lambda: key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def is_ca(cert) -> bool:
    basic = extension(cert, ExtensionOID.BASIC_CONSTRAINTS)
    return bool(basic and basic.ca)


def for_server(cert) -> bool:
    """CA 인증서만 따로 붙여 넣은 것인지, CA 표시가 붙은 서버 인증서(openssl req -x509의 기본)인지 가른다."""
    return not is_ca(cert) or bool(names_in(cert)) or bool(re.fullmatch(r"localhost|[\w*-]+(?:\.[\w-]+)+", name_of(cert.subject)))


def signed_by(cert, issuer) -> bool:
    return cert.issuer == issuer.subject and ask(lambda: cert.verify_directly_issued_by(issuer) is None, False)


def look_cert(cert, now, host="", role="서버 인증서") -> Card:
    card = Card(f"{role}: {name_of(cert.subject)}")
    names, own = names_in(cert), cert.issuer == cert.subject
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    key = ask(cert.public_key)
    strength, weak = key_text(key)
    digest = ask(lambda: cert.signature_hash_algorithm.name, "")
    leaf = role == "서버 인증서"
    days = (end - now).days
    card.facts = [
        ("쓸 수 있는 주소", ", ".join(clean(readable(n), 80) for n in names[:30]) + (f" 외 {len(names) - 30}개" if len(names) > 30 else "") or "없음", "브라우저는 이 목록에 있는 주소에서만 이 인증서를 받아들입니다."),
        ("발급한 곳", name_of(cert.issuer), "이 이름은 누구나 적을 수 있습니다. 진짜인지는 브라우저가 가진 목록과 서명으로 확인합니다."),
        ("기간", f"{start:%Y-%m-%d}부터 {end:%Y-%m-%d}까지", f"{days}일 남았습니다." if now <= end and now >= start else "지금은 쓸 수 없는 기간입니다."),
        ("키", strength, "키가 짧으면 서버인 척할 수 있는 비밀 키를 계산해 낼 수 있습니다."),
        ("서명 방식", clean(ask(lambda: cert.signature_algorithm_oid._name, "") or "알 수 없음", 60), "발급한 곳이 내용을 보증하는 도장입니다."),
        ("지문(SHA-256)", cert.fingerprint(hashes.SHA256()).hex(), "같은 인증서인지 비교할 때 씁니다."),
    ]
    if not leaf:
        card.facts = card.facts[1:]
    uses = extension(cert, ExtensionOID.EXTENDED_KEY_USAGE)
    if uses:
        card.facts.insert(-1, ("쓰임", ", ".join(USES.get(u, u.dotted_string) for u in list(uses)[:10]), "적힌 용도로만 쓸 수 있습니다."))
    if leaf and not own:
        logs = extension(cert, ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS)
        count = len(list(logs)) if logs else 0
        card.facts.insert(-1, ("공개 기록(CT)", f"{count}곳" if count else "없음", "공개 기관은 발급한 인증서를 누구나 볼 수 있는 기록에 올립니다. 회사 안에서 만든 인증서에는 없는 것이 보통입니다."))

    if now > end:
        card.add("높음", "기간이 끝남", f"{end:%Y-%m-%d}까지", "브라우저가 접속을 막습니다. 방문자가 경고를 무시하는 버릇이 들면 가짜 서버에도 속습니다.", "새로 발급받고, Let's Encrypt의 certbot 같은 프로그램으로 자동 갱신합니다.")
    elif now < start:
        card.add("높음", "아직 시작 전", f"{start:%Y-%m-%d}부터", "시작하는 날까지 브라우저가 거부합니다.", "서버와 내 컴퓨터의 시계가 맞는지 먼저 확인합니다.")
    elif leaf and days < min(30, (end - start).days / 3):
        card.add("낮음", "곧 끝남", f"{days}일 남음", "갱신을 놓치면 사이트가 열리지 않습니다.", "자동 갱신이 실제로 돌고 있는지 확인합니다.")
    if weak:
        card.add("높음", "약한 키", strength, "지금의 컴퓨터로 비밀 키를 알아낼 수 있거나, 브라우저가 거부하는 방식입니다.", "RSA 2048비트 이상이나 타원곡선 P-256으로 새로 만듭니다.")
    if digest in OLD_HASH and not own:
        card.add("높음", "낡은 서명 방식", digest.upper(), "내용이 다른데도 서명이 같은 인증서를 만들 수 있는 방식이라 브라우저가 거부합니다.", "SHA-256 이상으로 다시 발급받습니다.")
    if not leaf:
        if not is_ca(cert):
            card.add("높음", "발급할 권한이 없는 인증서", name_of(cert.subject), "다른 인증서를 보증할 수 있다는 표시(CA)가 없어서, 이 인증서로 서명한 것은 거부됩니다.", "발급 기관이 준 중간 인증서를 넣습니다.")
        return card
    if own:
        card.add("중간", "스스로 만든 인증서", name_of(cert.issuer), "발급한 곳과 주인이 같습니다. 보증해 주는 곳이 없어서, 가짜 서버가 만든 것과 구별할 수 없습니다.", "공개 사이트라면 Let's Encrypt처럼 믿을 수 있는 곳에서 받습니다. 내 컴퓨터의 실습용이라면 정상입니다.")
    if is_ca(cert):
        card.add("중간", "다른 인증서를 만들 수 있는 인증서", "CA 표시가 있음", "서버가 털리면 아무 사이트의 인증서나 만들 수 있게 됩니다. 이 인증서를 믿게 설정한 컴퓨터가 모두 위험합니다.", "발급용과 서버용 인증서를 나눕니다.")
    if not names:
        card.add("높음", "쓸 수 있는 주소가 적혀 있지 않음", f"이름(CN) {name_of(cert.subject)}", "요즘 브라우저는 CN 칸을 보지 않고 SAN 목록만 봅니다. 목록이 없으면 어떤 주소에서도 경고가 나옵니다.", "SAN에 주소를 넣어 다시 만듭니다.")
    if host and names and not covers(names, host):
        card.add("높음", "주소가 맞지 않음", f"{readable(host)}은(는) 목록에 없음", "다른 사이트의 인증서이므로 브라우저가 접속을 막습니다. 별표(*)는 한 칸만 대신합니다.", "이 주소를 넣어 다시 발급받습니다.")
    if uses and not {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE} & set(uses):
        card.add("중간", "서버용이 아닌 인증서", ", ".join(USES.get(u, u.dotted_string) for u in uses), "HTTPS 서버에 쓰면 거부됩니다.", "서버 용도(serverAuth)로 발급받습니다.")
    limit = next((n for since, n in LIMITS if start.date() >= since), 0)
    length = (end - start).total_seconds() / 86400
    if limit and not own and length > limit + 1:
        card.add("낮음", "기간이 긴 인증서", f"{length:.0f}일", f"공개 기관은 이때 발급한 서버 인증서의 기간을 {limit}일로 제한합니다. 회사 안에서 만든 것이면 괜찮지만, 키가 새면 오래 악용됩니다.", "기간을 줄이고 자동으로 갱신합니다.")
    if inside := [n for n in names if INSIDE.search(n)]:
        card.add("낮음", "내부용으로 보이는 이름", ", ".join(inside[:5]), "공개 기관이 발급한 인증서의 이름은 공개 기록에 남아서, 누구나 이런 주소를 찾아낼 수 있습니다.", "내부 화면은 이름을 숨기는 대신 로그인과 접속 제한으로 막습니다. `*.example.com`으로 받으면 하나하나 드러나지 않습니다.")
    return card


def look_request(asked) -> Card:
    names = ask(lambda: names_in(asked), [])
    strength, weak = key_text(ask(asked.public_key))
    card = Card(f"발급 신청서(CSR): {name_of(asked.subject)}")
    card.facts = [("신청한 주소", ", ".join(clean(readable(n), 80) for n in names[:30]) or "없음", "발급 기관이 이 목록을 확인한 뒤 인증서에 넣습니다."), ("키", strength, "공개해도 되는 반쪽입니다. 비밀 키는 신청서에 들어 있지 않습니다.")]
    if weak:
        card.add("높음", "약한 키", strength, "발급 기관이 거절합니다.", "RSA 2048비트 이상이나 타원곡선 P-256으로 새로 만듭니다.")
    if ask(lambda: asked.is_signature_valid) is False:
        card.add("높음", "서명이 맞지 않음", name_of(asked.subject), "내용이 바뀌었거나 다른 키로 서명했습니다.", "신청서를 새로 만듭니다.")
    return card


def look_bundle(found: Bundle, host="", now=None) -> list[Card]:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cards = []
    if found.certs:
        whole = Card("한꺼번에 본 결과")
        certs = found.certs
        issuers = {id(c) for c in certs for other in certs if other is not c and signed_by(other, c)}
        leaves = [c for c in certs if id(c) not in issuers and not is_ca(c)] or [c for c in certs if id(c) not in issuers] or certs[:1]
        first = leaves[0]
        if len(certs) > 1:
            order, rest = [first], [c for c in certs if c is not first]
            while (above := next((c for c in rest if signed_by(order[-1], c)), None)):
                order.append(above)
                rest.remove(above)
            whole.facts.append(("이어진 순서", " ← ".join(name_of(c.subject) for c in order), "앞의 인증서를 뒤의 인증서가 보증합니다. 서명까지 확인했습니다."))
            if rest:
                whole.add("중간", "이어지지 않는 인증서가 있음", ", ".join(name_of(c.subject) for c in rest[:5]), "서버 인증서를 보증하지 않는 인증서입니다. 다른 사이트의 것이거나 잘못된 중간 인증서일 수 있습니다.", "발급 기관이 준 묶음(fullchain)을 그대로 씁니다.")
            elif order != certs:
                whole.add("낮음", "순서가 바뀜", " → ".join(name_of(c.subject) for c in certs[:6]), "서버 인증서부터 보증하는 순서로 보내야 합니다. 순서를 스스로 고치지 못하는 프로그램은 접속에 실패합니다.", "서버 인증서를 맨 앞에 두고, 그것을 보증하는 인증서를 차례로 붙입니다.")
        elif not is_ca(first) and first.issuer != first.subject:
            whole.add("낮음", "중간 인증서가 없음", f"발급한 곳: {name_of(first.issuer)}", "서버가 이 하나만 보내면 휴대폰 앱이나 프로그램이 접속에 실패할 수 있습니다. 서버 인증서만 따로 붙여 넣었다면 괜찮습니다.", "서버에는 중간 인증서까지 든 묶음(fullchain)을 넣습니다.")
        own_key = public_bytes(ask(first.public_key))
        for block in found.keys:
            key = ask(lambda: serialization.load_pem_private_key(block, None) if block.startswith(b"-----") else serialization.load_der_private_key(block, None))
            if key and own_key:
                same = public_bytes(key.public_key()) == own_key
                whole.facts.append(("비밀 키의 짝", "맞음" if same else "맞지 않음", "서버 인증서에 든 공개 키와 비교했습니다."))
                if not same:
                    whole.add("높음", "비밀 키가 인증서와 짝이 아님", name_of(first.subject), "이대로 서버에 넣으면 HTTPS가 켜지지 않습니다.", "인증서를 신청할 때 만든 비밀 키를 찾거나, 새 키로 다시 발급받습니다.")
        if whole.facts or whole.issues:
            cards.append(whole)
        cards += [look_cert(c, now, host if c is first else "", "서버 인증서" if c in leaves and (host or for_server(c)) else "최상위 인증서" if c.issuer == c.subject else "중간 인증서")
                  for c in certs]
    cards += [look_request(r) for r in found.requests[:MAX_CERTS]]
    if found.keys:
        warning = Card("비밀 키")
        warning.add("높음", "비밀 키가 들어 있음", f"{len(found.keys)}개", "이 키를 가진 사람은 서버인 척할 수 있습니다. 이 화면은 키를 저장하거나 보여 주지 않지만, 메일이나 메신저로 받은 파일이라면 이미 새어 나간 것입니다.",
                    "비밀 키는 서버 밖으로 옮기지 말고, 남에게 보낸 적이 있으면 인증서를 폐기하고 새로 만듭니다.")
        cards.insert(0, warning)
    for card in cards:
        card.issues.sort(key=lambda i: SEVERITY_ORDER.index(i.severity))
    return cards


def make(subject, issuer, key, signer, start, end, names=(), ca=False, digest=None):
    """예제 인증서를 만든다."""
    def label(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
    build = (x509.CertificateBuilder().subject_name(label(subject)).issuer_name(label(issuer)).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if names:
        build = build.add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address(n)) if re.fullmatch(r"[\d.]+|.*:.*", n) else x509.DNSName(n) for n in names]), critical=False)
    return build.sign(signer, digest or hashes.SHA256())


@functools.lru_cache(1)
def samples() -> dict:
    """서버를 켠 뒤 처음 누를 때 한 번 만든다. 비밀 키는 버린다."""
    now, day = datetime.datetime.now(datetime.timezone.utc), datetime.timedelta(days=1)
    root, middle, site, old = (ec.generate_private_key(ec.SECP256R1()) for _ in range(4))
    weak = rsa.generate_private_key(65537, 1024)
    good = [make("shop.example", "연습용 중간 CA", site, middle, now - 10 * day, now + 80 * day, ["shop.example", "www.shop.example"]),
            make("연습용 중간 CA", "연습용 최상위 CA", middle, root, now - 100 * day, now + 1000 * day, ca=True)]
    bad = [make("admin.shop.example", "옛날 회사 CA", weak, old, now - 900 * day, now - 30 * day, ["admin.shop.example"])]
    return {key: (label, "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs), host) for key, label, certs, host in (
        ("good", "제대로 된 예제", good, "www.shop.example"), ("bad", "문제 있는 예제", bad, "shop.example"))}


def register(app):
    @app.route("/tools/cert", methods=["GET", "POST"])
    def cert_tool():
        cards, error, given, host = [], None, "", ""
        if request.method == "POST":
            sample = samples().get(request.form.get("sample", ""))
            sent = request.files.get("file")
            if sample:
                _label, given, host = sample
                data = given.encode()
            else:
                data = sent.read(MAX_INPUT) if sent and sent.filename else request.form.get("text", "").encode("utf-8", "replace")
                host = request.form.get("host", "").strip()[:300]
            place = split_address(host).host if host else ""
            found = read_bundle(data)
            cards = look_bundle(found, place)
            if host and not place:
                error = "사이트 주소를 읽지 못해 이름은 비교하지 않았습니다."
            if not cards:
                error = ("인증서를 찾지 못했습니다. `-----BEGIN CERTIFICATE-----`로 시작하는 글이나 .crt, .pem, .der, .p7b 파일을 넣어 주세요. "
                         ".pfx와 .p12는 비밀 키가 든 파일이라 받지 않습니다.") if not found.broken else "인증서가 중간에 잘렸거나 글자가 바뀌어 읽을 수 없습니다."
        return render_template("cert_tool.html", cards=cards, error=error, given=given, host=host, samples={"good": "제대로 된 예제", "bad": "문제 있는 예제"})
