"""로그인 연동 살펴보기: OAuth 주소, 제공자 설정, SAML."""

import base64
import json
import zlib
from urllib.parse import quote, urlencode

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.sso_tool import SAML, SAMPLES, assertion, is_sso, look_sso, response

GOOD = {"response_type": "code", "client_id": "app", "redirect_uri": "https://app.example/cb", "scope": "openid email", "state": "mV3s8Kq0Zx71LpWd", "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"}


def ask(**change):
    query = {k: v for k, v in {**GOOD, **change}.items() if v is not None}
    return "https://login.example/authorize?" + urlencode(query)


def titles(text):
    return {f.title: f.severity for f in look_sso(text).findings}


@pytest.mark.parametrize("change, title, severity", [
    ({"code_challenge": None, "code_challenge_method": None}, "PKCE가 없음", "중간"), ({"code_challenge_method": None}, "PKCE를 plain으로 씀", "중간"), ({"state": None}, "state가 없음", "낮음"),
    ({"state": "1234"}, "state를 짐작할 수 있음", "중간"), ({"state": "/my/orders"}, "state를 짐작할 수 있음", "중간"), ({"redirect_uri": "http://app.example/cb"}, "코드를 암호화 없이 돌려받음", "높음"),
    ({"redirect_uri": "clubapp://login"}, "앱의 이름으로 돌려받음", "낮음"), ({"redirect_uri": "https://app.example/cb/../x"}, "돌려받을 주소를 비틀었음", "높음"), ({"redirect_uri": "https://app.example@evil.example/"}, "돌려받을 주소를 비틀었음", "높음"),
    ({"redirect_uri": "https://app.example/cb?next=https://b.example/"}, "돌려받을 주소 안에 또 다른 주소가 있음", "중간"), ({"client_secret": "abcd1234"}, "앱의 비밀 값이 주소에 있음", "높음"), ({"scope": "openid https://mail.google.com/"}, "넓은 권한을 달라고 함", "낮음"),
])
def test_login_address(change, title, severity):
    assert titles(ask(**change)) == {title: severity}


def test_login_address_as_a_whole():
    assert not titles(ask()) and not titles(ask(redirect_uri="http://127.0.0.1:8123/cb")) and not titles(ask(redirect_uri="http://[::1]:8123/cb"))
    assert titles("https://login.example/authorize?response_type=token&client_id=a") == {"토큰을 주소로 바로 받음": "중간", "내가 시작한 로그인인지 확인할 수 없음": "높음"}
    assert "nonce가 없음" in titles("https://login.example/authorize?response_type=id_token&client_id=a&state=mV3s8Kq0Zx71LpWd")
    back = "https://app.example/cb?code=SplxlOBeZQQYbYS6WxSbIA&state="
    assert not titles(ask() + "\n" + back + GOOD["state"]) and titles(ask() + "\n" + back + "other-value-here") == {"시작할 때와 다른 state로 돌아옴": "높음"}
    assert titles("https://app.example/cb#access_token=ya29.abcdef&state=x") == {"주소에 토큰이 실려 있음": "중간"} and titles("https://app.example/cb?access_token=ya29.abcdef&state=x") == {"주소에 토큰이 실려 있음": "높음"}
    assert not titles("https://app.example/cb?error=access_denied&state=abc")
    assert titles("grant_type=password&username=kim&password=hunter2") == {"앱이 비밀번호를 직접 받음": "높음"} and titles("grant_type=authorization_code\n&code=abc\n&client_id=a") == {"PKCE가 없음": "중간"}
    assert "hunter2" not in str(look_sso("grant_type=password&username=kim&password=hunter2")) and "SplxlOBe" not in str(look_sso(back + "abcdefgh"))


def test_provider():
    good = {"issuer": "https://a.example", "authorization_endpoint": "https://a.example/auth", "token_endpoint": "https://a.example/token", "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["plain", "S256"]}
    assert not titles(json.dumps(good)) and is_sso(json.dumps(good))
    assert titles(SAMPLES["provider"][1]) == {"암호화되지 않은 주소가 있음": "높음", "서명 없는 토큰을 허락함": "높음", "앱이 비밀번호를 직접 받는 방법을 허락함": "중간", "PKCE의 S256을 알리지 않음": "중간"}
    assert titles(json.dumps({**good, "code_challenge_methods_supported": 3, "grant_types_supported": ["implicit", 5]})) == {"PKCE의 S256을 알리지 않음": "낮음", "토큰을 주소로 바로 주는 방법을 허락함": "낮음"}


REAL = assertion("_a1", "kim@corp.example", "user", "_a1")
FAKE = assertion("_b2", "boss@corp.example", "admin")


@pytest.mark.parametrize("text, expected", [
    (response(REAL), {}), (response(assertion("_a1", "kim@corp.example", "user")), {"서명이 없음": "높음"}),
    (response(FAKE, REAL), {"서명되지 않은 로그인 증명이 섞여 있음": "높음"}),
    (response(REAL.replace("  </saml:Assertion>", FAKE + "\n  </saml:Assertion>")), {"엉뚱한 자리에 든 로그인 증명": "높음"}),
    (response(assertion("_b2", "boss@corp.example", "admin", "_a1"), assertion("_a1", "kim@corp.example", "user")), {"서명이 자기를 감싼 요소가 아닌 곳을 가리킴": "높음", "서명되지 않은 로그인 증명이 섞여 있음": "높음"}),
    (response(REAL, FAKE.replace("_b2", "_a1")), {"같은 번호를 가진 요소가 둘 이상": "높음", "서명되지 않은 로그인 증명이 섞여 있음": "높음"}),
    (response(assertion("_a1", "kim@corp.example", "user", "_zz")), {"서명이 가리키는 요소가 없음": "높음", "서명되지 않은 로그인 증명이 섞여 있음": "높음"}),
    (response(REAL.replace("kim@corp.example", "boss@corp.example<!---->.evil.example")), {"이름 가운데에 주석이 끼어 있음": "높음"}),
    (response(REAL.replace("2001/04/xmldsig-more#rsa-sha256", "2000/09/xmldsig#rsa-sha1")), {"오래된 서명 방식(SHA-1)": "중간"}), (response(REAL.replace("2001/04/xmldsig-more#rsa-sha256", "2000/09/xmldsig#hmac-sha1")), {"비밀 값으로 만든 서명": "높음"}),
    (response(REAL.replace("http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:T", "http://www.w3.org/TR/1999/REC-xslt-19991116\"/></ds:T")), {"서명하기 전에 문서를 바꾸는 규칙": "높음"}),
    (response(REAL.replace("<saml:AudienceRestriction><saml:Audience>https://hr.example/saml</saml:Audience></saml:AudienceRestriction>", "")), {"어느 앱에 준 증명인지 적지 않음": "중간"}),
    (response(REAL.replace("2028-02-14T05:26:08Z", "2029-02-14T05:26:08Z")), {"너무 오래 쓸 수 있음": "낮음"}), (response(REAL).replace('Destination="https', 'Destination="http'), {"로그인 문서를 암호화 없이 보냄": "높음"}),
    ('<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]>' + response(REAL), {"로그인 문서에 DTD가 있음": "높음"}),
])
def test_saml(text, expected):
    assert titles(text) == expected


def test_saml_shapes():
    text = response(FAKE, REAL)
    packed = base64.b64encode(text.encode()).decode()
    assert titles(packed) == titles(text) == titles("SAMLResponse=" + quote(packed, safe="") + "&RelayState=x") and is_sso(packed) and is_sso("SAMLResponse=" + quote(packed, safe=""))
    shrink = zlib.compressobj(9, zlib.DEFLATED, -15)
    asked = f'<samlp:AuthnRequest xmlns:samlp="{SAML}protocol" ID="_r" AssertionConsumerServiceURL="http://hr.example/acs"/>'
    url = "https://login.example/sso?SAMLRequest=" + quote(base64.b64encode(shrink.compress(asked.encode()) + shrink.flush()).decode(), safe="")
    assert titles(url) == {"로그인 문서를 암호화 없이 보냄": "높음"} and tool_for_text(url) == "sso_tool"
    looked = look_sso(text)
    assert "boss@" not in str(looked) and [p[1] for p in looked.parts if p[0] == "로그인하는 사람"] == ["bo***@corp.example", "ki***@corp.example"]
    metadata = f'<md:EntityDescriptor xmlns:md="{SAML}metadata" entityID="x"><md:SPSSODescriptor WantAssertionsSigned="{{}}"><md:AssertionConsumerService Location="https://a.example"/></md:SPSSODescriptor></md:EntityDescriptor>'
    assert not titles(metadata.format("true")) and titles(metadata.format("false")) == {"서명된 증명을 요구하지 않음": "중간"}


def test_page_and_errors(client):  # noqa: F811
    for key, (_name, text) in SAMPLES.items():
        assert is_sso(text) and tool_for_text(text) == "sso_tool"
        assert 'class="sev sev-높음"' in send(client, "/tools/sso", sample=key).text
    for text, said in (("", "하나를 붙여"), ("hello", "아닌 것 같습니다"), ("https://a.example/", "아닌 것 같습니다"), (response(REAL)[:900], "XML을 읽을 수 없습니다"), ("https://a.example/?response_type=code&client_id=a&redirect_uri=https://[x", "PKCE가 없음")):
        assert said in send(client, "/tools/sso", text=text).text
    assert tool_for_text("https://a.example/?q=response_type") == "url_tool"
