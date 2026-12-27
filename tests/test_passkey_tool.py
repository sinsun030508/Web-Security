"""패스키(WebAuthn) 살펴보기와 서버 코드 검사."""

import json

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.code_check import check_code, guess_lang
from lab.passkey_tool import Cbor, Device, b64, look_passkey, raw, sample

SITE, IDENT = "https://shop.example", b"i" * 32
ONE, TWO = bytes(range(32)), bytes(range(32, 64))


def ask(challenge=ONE, **more):
    return {"challenge": b64(challenge), "rpId": "shop.example", "allowCredentials": [], "userVerification": "required", **more}


def create(challenge=ONE, **more):
    return {"rp": {"id": "shop.example", "name": "s"}, "user": {"id": b64(b"\x01\xff" * 16), "name": "mina"}, "challenge": b64(challenge),
            "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in (-7, -257)], "excludeCredentials": [{"id": "AAAA"}], "authenticatorSelection": {"userVerification": "required"}, **more}


def look(*parts):
    return look_passkey("\n".join(json.dumps(p) for p in parts))


def titles(*parts):
    return {f.title for f in look(*parts).findings}


def test_good_flow_is_quiet():
    device = Device("shop.example", IDENT)
    looked = look(create(), device.make(ONE, SITE), ask(TWO), device.sign(TWO, SITE))
    assert looked.findings == [] and ("서명", "앞에서 등록한 공개 열쇠로 확인됨") in looked.items[3].rows


@pytest.mark.parametrize("options, title", [
    (ask(b"12345678"), "challenge가 짧음"),
    (ask(b"login-challenge-2028"), "challenge를 짐작할 수 있음"),
    (ask(b"17859840001234567"), "challenge를 짐작할 수 있음"),
    (ask(bytes(32)), "challenge를 짐작할 수 있음"),
    (ask(userVerification="discouraged"), "본인 확인을 하지 않게 함"),
    (ask(rpId="https://shop.example"), "rpId가 도메인이 아님"),
    (ask(rpId="10.0.0.5"), "rpId가 도메인이 아님"),
    (create(user={"id": b64(b"mina@shop.example"), "name": "mina@shop.example"}), "사용자 번호에 개인정보를 넣음"),
    (create(pubKeyCredParams=[{"type": "public-key", "alg": -65535}]), "SHA-1 서명을 받음"),
    (create(pubKeyCredParams=[{"type": "public-key", "alg": -7}]), "일부 기기는 등록할 수 없음"),
])
def test_options(options, title):
    assert title in titles(options)


def test_answers():
    device = Device("shop.example", IDENT)
    made = device.make(ONE, SITE)
    assert titles(ask(ONE), device.sign(TWO, SITE)) == {"서버가 준 challenge가 아님"}
    assert titles(ask(), device.sign(ONE, "https://other.example")) == {"다른 사이트에서 만든 답"}
    assert titles(ask(), device.sign(ONE, "http://shop.example")) == {"https가 아닌 곳에서 만든 답"}
    assert titles(ask(), Device("other.example", IDENT).sign(ONE, SITE)) == {"다른 사이트의 패스키"}
    assert titles(ask(), device.sign(ONE, SITE, flags=4)) == {"사람이 누르지 않은 답"}
    assert titles(ask(), device.sign(ONE, SITE, flags=1)) == {"본인을 확인하지 않은 답"}
    assert titles(ask(), device.sign(ONE, SITE, flags=0x15)) == {"맞지 않는 표시"}
    assert titles(ask(allowCredentials=[{"id": b64(b"x" * 32)}]), device.sign(ONE, SITE)) == {"정해 준 패스키가 아님"}
    assert titles(create(), made, Device("shop.example", IDENT).sign(TWO, SITE)) == {"서명이 맞지 않음"}
    assert titles(create(), made, ask(TWO), device.sign(TWO, "https://old.shop.example")) == {"등록한 곳과 다른 주소에서 만든 답"}
    assert titles(ask(ONE), ask(ONE)) == {"같은 challenge를 두 번 줌"}
    swapped = device.sign(ONE, SITE)
    swapped["response"]["clientDataJSON"] = made["response"]["clientDataJSON"]
    assert "다른 일에 만든 답" in titles(swapped)


def test_synced_passkey_keeps_zero():
    device = Device("shop.example", IDENT)
    assert titles(device.sign(ONE, SITE, count=0), device.sign(TWO, SITE, count=0)) == set()
    assert titles(device.sign(ONE, SITE, count=9), device.sign(TWO, SITE, count=3)) == {"서명 횟수가 늘지 않음"}


def test_reading():
    assert raw([1, 2]) == raw({"type": "Buffer", "data": [1, 2]}) == raw({"0": 1, "1": 2}) == raw("AQI") == raw("AQI=") == b"\x01\x02"
    assert raw("한글") is None and raw("A") is None and raw([300]) is None
    assert Cbor(bytes.fromhex("a2010220f5")).read() == {1: 2, -1: True}
    for bad in ("", "5820", "bf", "9affffffff", "81" * 40, "a18001"):
        with pytest.raises(ValueError):
            Cbor(bytes.fromhex(bad)).read()


def test_sample_wrapped_and_personal():
    looked = look_passkey(json.dumps({"log": [{"publicKey": create(user={"id": "AAAA", "name": "mina@shop.example"})}]}))
    assert looked.items[0].kind == "create" and "mina@" not in repr(looked.items[0].rows)
    assert len(look_passkey(sample()).findings) == 5


def test_page_and_routing():
    assert tool_for_text(sample()) == "passkey_tool" == tool_for_file("a.json", sample().encode())
    client = create_app(progress_path=None).test_client()
    client.get("/tools/passkey")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    assert "같은 challenge에 답이 두 번 옴" in client.post("/tools/passkey", data={"csrf_token": token, "sample": "1"}).get_data(as_text=True)
    device = Device("shop.example", IDENT).sign(ONE, SITE)
    for key in ("clientDataJSON", "authenticatorData", "signature"):
        for value in (None, 5, "", "AAAA", "@@", [1], {"a": 1}, b64(b"[]"), b64(b'{"origin": 5, "challenge": [1]}'), b64(b'{"origin": "http://[", "type": {}}')):
            broken = json.dumps({**device, "response": {**device["response"], key: value}})
            assert client.post("/tools/passkey", data={"csrf_token": token, "text": broken}).status_code == 200


def test_options_variable_is_not_apache():
    assert guess_lang("import webauthn\n\ndef start():\n    options = make()\n    return options\n") == "python"
    assert guess_lang("Options +Indexes\nAllowOverride None\n") == "conf"


@pytest.mark.parametrize("lang, line, expected", [
    ("python", 'verify_registration_response(credential=c, expected_origin=request.headers["Origin"])', True),
    ("python", 'verify_registration_response(credential=c, expected_origin=f"https://{request.host}")', True),
    ("python", 'verify_registration_response(credential=c, expected_origin=ORIGIN, expected_challenge=session.pop("c"))', False),
    ("python", '# expected_origin=request.headers["Origin"]', False),
    ("js", "const v = await verifyAuthenticationResponse({ expectedOrigin: req.headers.origin })", True),
    ("js", "const v = await verifyAuthenticationResponse({ expectedOrigin: `https://${req.get('host')}` })", True),
    ("js", "const v = await verifyAuthenticationResponse({ expectedChallenge: () => true })", True),
    ("js", "const v = await verifyAuthenticationResponse({ expectedChallenge: req.session.challenge, expectedOrigin: origin })", False),
    ("go", 'w, _ := webauthn.New(&webauthn.Config{RPOrigins: []string{r.Header.Get("Origin")}})', True),
    ("ruby", "WebAuthn.configure { |config| config.allowed_origins = [request.origin] }", True),
    ("java", 'RelyingParty.builder().origins(Set.of(request.getHeader("Origin"))).build();', True),
    ("cs", 'new Fido2Configuration { Origins = new HashSet<string> { Request.Headers["Origin"] } };', True),
])
def test_server_code(lang, line, expected):
    text = {"python": "import webauthn\n", "js": 'import "@simplewebauthn/server";\n', "ruby": "require 'webauthn'\n"}.get(lang, "// webauthn\n") + line + "\n"
    assert ("passkey" in {i.key for i in check_code(text, lang=lang).issues}) is expected
