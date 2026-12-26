import datetime
import io
import random

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_pcap_auto import client, send  # noqa: F401

from lab.cert_tool import covers, look_bundle, make, read_bundle, samples

NOW, DAY = datetime.datetime(2026, 12, 26, tzinfo=datetime.timezone.utc), datetime.timedelta(days=1)
PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
ROOT, MIDDLE, SITE = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
root = make("Root", "Root", ROOT, ROOT, NOW - 999 * DAY, NOW + 999 * DAY, ca=True)
middle = make("Middle", "Root", MIDDLE, ROOT, NOW - 99 * DAY, NOW + 999 * DAY, ca=True)
site = make("a.test", "Middle", SITE, MIDDLE, NOW - 9 * DAY, NOW + 80 * DAY, ["a.test", "*.a.test"])


def pem(*certs):
    return b"\n".join(c.public_bytes(PEM) for c in certs)


def key_pem(key, form=serialization.PrivateFormat.PKCS8):
    return key.private_bytes(PEM, form, serialization.NoEncryption())


def titles(data, host=""):
    return [i.title for card in look_bundle(read_bundle(data), host, NOW) for i in card.issues]


def one(**changes):
    settings = {"subject": "a.test", "issuer": "Middle", "key": SITE, "signer": MIDDLE, "start": NOW - 9 * DAY, "end": NOW + 80 * DAY, "names": ["a.test"]} | changes
    return pem(make(**settings), middle)


def test_good_chain_is_quiet():
    assert titles(pem(site, middle), "www.a.test") == titles(pem(site, middle, root), "a.test") == []
    cards = look_bundle(read_bundle(pem(site, middle, root)), "", NOW)
    assert cards[0].facts[0][1] == "a.test ← Middle ← Root" and [c.title.partition(":")[0] for c in cards[1:]] == ["서버 인증서", "중간 인증서", "최상위 인증서"]
    assert titles(pem(root)) == [] and titles(pem(middle)) == []


@pytest.mark.parametrize("changes,title", [
    ({"end": NOW - DAY, "start": NOW - 50 * DAY}, "기간이 끝남"), ({"start": NOW + DAY}, "아직 시작 전"), ({"start": NOW - 80 * DAY, "end": NOW + 5 * DAY}, "곧 끝남"), ({"end": NOW + 300 * DAY}, "기간이 긴 인증서"),
    ({"key": rsa.generate_private_key(65537, 1024)}, "약한 키"), ({"names": []}, "쓸 수 있는 주소가 적혀 있지 않음"), ({"names": ["b.test"]}, "주소가 맞지 않음"), ({"names": ["a.test", "staging.a.test"]}, "내부용으로 보이는 이름"), ({"ca": True}, "다른 인증서를 만들 수 있는 인증서"),
])
def test_problems(changes, title):
    assert titles(one(**changes), "a.test") == [title]


def test_limits_follow_the_day_it_was_issued():
    long = {"start": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc), "end": NOW + 30 * DAY}
    assert titles(one(**long)) == [] and titles(one(start=NOW - 9 * DAY, end=NOW + 191 * DAY)) == []


def test_chain_problems():
    assert titles(pem(site)) == ["중간 인증서가 없음"] and titles(pem(middle, site)) == ["순서가 바뀜"]
    other = make("Middle", "Root", ROOT, ROOT, NOW - DAY, NOW + 99 * DAY, ca=True)  # 이름은 같지만 키가 다르다
    assert titles(pem(site, other)) == ["이어지지 않는 인증서가 있음"]
    mine = make("localhost", "localhost", SITE, SITE, NOW - DAY, NOW + 99 * DAY, ["localhost"])
    assert titles(pem(mine)) == ["스스로 만든 인증서"]


def test_wrong_use_and_other_formats():
    built = (x509.CertificateBuilder().subject_name(site.subject).issuer_name(middle.subject).public_key(SITE.public_key()).serial_number(5).not_valid_before(NOW).not_valid_after(NOW + 90 * DAY)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.test")]), False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False).sign(MIDDLE, hashes.SHA256()))
    assert titles(pem(built, middle)) == ["서버용이 아닌 인증서"]
    assert titles(site.public_bytes(DER)) == ["중간 인증서가 없음"]
    for encoding in (PEM, DER):
        assert set(read_bundle(pkcs7.serialize_certificates([site, middle], encoding)).certs) == {site, middle}
    asked = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.test")])).sign(ed25519.Ed25519PrivateKey.generate(), None)
    for encoding in (PEM, DER):
        card, = look_bundle(read_bundle(asked.public_bytes(encoding)))
        assert "신청서" in card.title and not card.issues and ("키", "Ed25519") in [f[:2] for f in card.facts]


def test_der_that_ends_with_a_space_byte():
    key = ed25519.Ed25519PrivateKey.from_private_bytes(b"a" * 32)
    for number in range(1, 9000):
        der = make_numbered(key, number).public_bytes(DER)
        if der[-1:] in b" \n\t\r":
            break
    assert der[-1:].isspace() and len(read_bundle(der).certs) == 1


def make_numbered(key, number):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.test")])
    return x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(number).not_valid_before(NOW).not_valid_after(NOW + DAY).sign(key, None)


def test_private_keys_are_noticed_but_never_shown():
    for form in (serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL):
        block = key_pem(SITE, form)
        found = read_bundle(pem(site, middle) + block)
        text = repr(look_bundle(found, "", NOW)) + repr(found)
        assert "비밀 키가 들어 있음" in text and "'맞음'" in text and block.split(b"\n")[1].decode() not in text
    assert "비밀 키가 인증서와 짝이 아님" in titles(pem(site, middle) + key_pem(ROOT))
    locked = SITE.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"x"))
    assert titles(locked) == ["비밀 키가 들어 있음"]
    assert titles(SITE.private_bytes(DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())) == ["비밀 키가 들어 있음"]


@pytest.mark.parametrize("name,host,same", [("a.test", "A.test.", True), ("*.a.test", "x.a.test", True), ("*.a.test", "a.test", False), ("*.a.test", "y.x.a.test", False), ("*.test", "a.test", False), ("*", "a.test", False), ("w*.a.test", "w1.a.test", False), ("10.0.0.1", "10.0.0.1", True)])
def test_names(name, host, same):
    assert covers([name], host) is same


def test_broken():
    dice, der, text = random.Random(4), site.public_bytes(DER), pem(site, middle)
    for _ in range(400):
        for base in (der, text):
            data = bytearray(base)
            for _ in range(dice.randint(1, 6)):
                data[dice.randrange(len(data))] = dice.randrange(256)
            look_bundle(read_bundle(bytes(data)), "a.test", NOW)
    look_bundle(read_bundle(b"-----BEGIN CERTIFICATE-----" * 30_000), "", NOW)
    assert read_bundle(b"") .certs == [] and read_bundle(text[:300]).certs == []


def test_page(client):  # noqa: F811
    assert "이어진 순서" in send(client, "/tools/cert", sample="good").text and "고칠 곳을 찾지 못했습니다" in send(client, "/tools/cert", sample="good").text
    assert "약한 키" in send(client, "/tools/cert", sample="bad").text and set(samples()) == {"good", "bad"}
    page = send(client, "/tools/cert", file=(io.BytesIO(pem(site) + key_pem(SITE)), "a.pem"), host="https://b.test/x").text
    assert "주소가 맞지 않음" in page and key_pem(SITE).split(b"\n")[1].decode() not in page
    assert "찾지 못했습니다" in send(client, "/tools/cert", text="안녕").text and "잘렸거나" in send(client, "/tools/cert", text="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----").text
    assert "/tools/cert" in client.get("/tools").text and client.get("/tools/cert").status_code == 200
    evil = make("<script>alert(1)</script>", "<b>x</b>", SITE, MIDDLE, NOW, NOW + DAY, ["a.test"])
    page = send(client, "/tools/cert", text=pem(evil).decode()).text
    assert "<script>alert" not in page and "<b>x" not in page
