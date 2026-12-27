"""보낼 HAR 파일 살펴보기와, 화면 녹화나 오류 수집 도구에 개인정보까지 보내는 코드 찾기."""

import base64
import json
import random
import urllib.parse

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study125 import BUYERS, sent_file
from lab.code_base import HELP
from lab.code_check import check_code
from lab.har_clean import clean_har
from lab.har_tool import entry, har_text, look_har, made_jwt, sample_har
from lab.key_tool import letters

AT = "2026-12-20T10:00:00.000+09:00"
WORD = letters(24, 900)


def titles(text, **more):
    return {f.title: f.severity for f in look_har(text, **more).findings}


def one(**parts):
    """요청 하나짜리 기록을 가린 다음, 그 요청."""
    text, _work = clean_har(har_text([entry(AT, parts.pop("method", "GET"), parts.pop("url", "https://a.example/"), **parts)]))
    assert WORD not in text
    return json.loads(text)["log"]["entries"][0]


def test_samples():
    full, trimmed = titles(sample_har()), titles(sample_har(True))
    assert full["입력한 비밀번호가 그대로 들어 있음"] == full["로그인한 채로 들어갈 수 있는 쿠키"] == full["로그인 토큰이 들어 있음"] == "높음" and full["주소에 든 토큰"] == full["사람의 정보가 들어 있음"] == "중간"
    assert "로그인한 채로 들어갈 수 있는 쿠키" not in trimmed and trimmed["로그인 토큰이 들어 있음"] == "높음"
    assert any("Set-Cookie" in n for n in look_har(sample_har(True)).notes) and look_har(sample_har()).notes == []


@pytest.mark.parametrize("text", [sample_har(), sample_har(True), sent_file()])
def test_cleaned_file_has_nothing_left(text):
    cleaned, work = clean_har(text)
    assert work.hits and look_har(cleaned).findings == [] and len(json.loads(cleaned)["log"]["entries"]) == 4
    shown = str(look_har(text))
    assert not any(value in cleaned or value in shown for value in work.tags if len(value) > 7)


@pytest.mark.parametrize("url,want", [
    (f"https://a.example/x?page=2&access_token={WORD}&z=1", "https://a.example/x?page=2&access_token=REDACTED-TOKEN-1&z=1"),
    (f"https://a.example/cb?code={WORD}&lang=ko", "https://a.example/cb?code=REDACTED-TOKEN-1&lang=ko"),
    (f"https://a.example/reset-password/{WORD}", "https://a.example/reset-password/REDACTED-TOKEN-1"),
    (f"https://kim:{WORD}@a.example/", "https://kim:REDACTED-PASSWORD-1@a.example/"),
    (f"https://a.example/cb#id_token={WORD}", "https://a.example/cb#id_token=REDACTED-TOKEN-1"),
    ("https://a.example/s?code=KR&next_token=abcdef12345&token_type=bearer&state=on", "https://a.example/s?code=KR&next_token=abcdef12345&token_type=bearer&state=on"),
])
def test_urls(url, want):
    assert one(url=url)["request"]["url"] == want


def test_token_inside_an_inner_url():
    inner = urllib.parse.quote(f"https://b.example/cb?session_id={WORD}&x=1", safe="")
    assert one(url=f"https://a.example/go?next={inner}")["request"]["url"] == "https://a.example/go?next=https://b.example/cb%3Fsession_id%3DREDACTED-TOKEN-1%26x%3D1"


def test_headers():
    got = one(headers=[("Cookie", f"a=1; sid={WORD}"), ("Authorization", "Bearer " + WORD), ("X-Api-Key", WORD), ("Referer", f"https://a.example/?token={WORD}"), ("Sec-Fetch-Mode", "cors"), ("X-Request-Id", "abc-123")], back=[("Set-Cookie", f"sid={WORD}; Path=/; HttpOnly"), ("Access-Control-Allow-Headers", "authorization, x-api-key")])
    assert [h["value"] for h in got["request"]["headers"]] == ["a=REDACTED-COOKIE-1; sid=REDACTED-COOKIE-2", "Bearer REDACTED-COOKIE-2", "REDACTED-COOKIE-2", "https://a.example/?token=REDACTED-COOKIE-2", "cors", "abc-123"]
    assert [h["value"] for h in got["response"]["headers"]] == ["sid=REDACTED-COOKIE-2; Path=/; HttpOnly", "authorization, x-api-key"]


@pytest.mark.parametrize("mime,text,want", [
    ("application/x-www-form-urlencoded", f"id=mina&pw={WORD}", "id=mina&pw=REDACTED-PASSWORD-1"),
    ("application/json", json.dumps({"user": {"newPassword": WORD, "age": 3}}), '{"user": {"newPassword": "REDACTED-PASSWORD-1", "age": 3}}'),
    ("application/json", json.dumps({"wrap": json.dumps({"refreshToken": WORD})}), json.dumps({"wrap": '{"refreshToken": "REDACTED-TOKEN-1"}'})),
    ("application/json", json.dumps([{"name": "otp", "value": 123456}, {"otp": 123456}]), '[{"name": "otp", "value": 123456}, {"otp": "REDACTED-PASSWORD-1"}]'),
    ("multipart/form-data; boundary=b", f'--b\r\nContent-Disposition: form-data; name="password"\r\n\r\n{WORD}\r\n--b--', '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nREDACTED-PASSWORD-1\r\n--b--'),
])
def test_what_i_sent(mime, text, want):
    assert one(method="POST", posted=(mime, text))["request"]["postData"]["text"] == want


@pytest.mark.parametrize("mime,body,want", [
    ("application/json", '{"password": "비밀번호", "token_type": "bearer", "tokens": 120}', '{"password": "비밀번호", "token_type": "bearer", "tokens": 120}'),
    ("text/html", f'<input type=hidden name=csrf value="{WORD}"><meta name="csrf-token" content={WORD}>', '<input type=hidden name=csrf value="REDACTED-TOKEN-1"><meta name="csrf-token" content=REDACTED-TOKEN-1>'),
    ("text/html", f'<script>cfg = {{accessToken: "{WORD}"}}</script>', '<script>cfg = {accessToken: "REDACTED-TOKEN-1"}</script>'),
    ("application/json", '{"mail": "kim@mail.example", "p": "010-0000-1234", "f": "logo@2x.png"}', '{"mail": "REDACTED-EMAIL-1", "p": "REDACTED-PHONE-1", "f": "logo@2x.png"}'),
    ("text/javascript", 'var token="abcdefgh12"; // kim@mail.example', 'var token="abcdefgh12"; // kim@mail.example'),
])
def test_what_i_got(mime, body, want):
    assert one(body=body, mime=mime)["response"]["content"]["text"] == want


def test_same_value_elsewhere():
    got = one(headers=[("x-api-key", WORD + '"\\/ 가')], body=json.dumps({"note": f"열쇠 {WORD}\"\\/ 가 끝", "enc": urllib.parse.quote(WORD + '"\\/ 가', safe="")}, ensure_ascii=False))
    assert got["response"]["content"]["text"] == '{"note": "열쇠 REDACTED-TOKEN-1 끝", "enc": "REDACTED-TOKEN-1"}'


def test_bodies():
    row = entry(AT, "GET", "https://a.example/", body=base64.b64encode(f'{{"token": "{WORD}"}}'.encode()).decode())
    row["response"]["content"]["encoding"] = "base64"
    picture = entry(AT, "GET", "https://a.example/a.png", body=base64.b64encode(b"\x89PNG\0" + WORD.encode()).decode(), mime="image/png")
    picture["response"]["content"]["encoding"] = "base64"
    cleaned, work = clean_har(har_text([row, picture]))
    first, second = [e["response"]["content"] for e in json.loads(cleaned)["log"]["entries"]]
    assert first["text"] == '{"token": "REDACTED-TOKEN-1"}' and "encoding" not in first and second["text"] == "" and work.dropped == 1
    short = json.loads(clean_har(har_text([entry(AT, "GET", "https://a.example/", body="이름: 하루")]), bodies=False)[0])
    assert short["log"]["entries"][0]["response"]["content"]["text"] == ""


def test_websocket_and_other_cells():
    row = entry(AT, "GET", "wss://a.example/")
    row["_webSocketMessages"] = [{"type": "send", "time": 1, "opcode": 1, "data": json.dumps({"auth": WORD})}]
    row["_initiator"] = {"type": "script", "stack": {"callFrames": [{"url": f"https://a.example/a.js?token={WORD}"}]}}
    cleaned = clean_har(har_text([row]))[0]
    assert WORD not in cleaned and cleaned.count("REDACTED-TOKEN-1") == 2


def test_expired_jwt():
    old, new = made_jwt(1, 1_700_000_000), made_jwt(2, 1_900_000_000)
    def got(jwt):
        return look_har(har_text([entry(AT, "GET", "https://a.example/", [("authorization", "Bearer " + jwt)])]), now=1_800_000_000)
    assert [f.title for f in got(old).findings] == ["기한이 끝난 토큰"] and got(old).rows[0][4].startswith("끝남")
    assert [f.title for f in got(new).findings] == ["로그인 토큰이 들어 있음"] and "아직 통함" in got(new).rows[0][4]


def test_random_places():
    """지어낸 값을 여러 자리에 섞어 넣고, 어떤 모양으로도 남지 않는지."""
    dice, secrets, rows = random.Random(7), [], []
    for n in range(120):
        odd = "".join(dice.choice("abcXYZ0189!@#$%^&*()+/='\"\\<>?;:, 가나") for _ in range(dice.randint(9, 24))).strip() + str(n)
        secrets.append(odd)
        rows.append(dice.choice([
            lambda: entry(AT, "GET", "https://a.example/?token=" + urllib.parse.quote(odd, safe="")),
            lambda: entry(AT, "POST", "https://a.example/", posted=("application/x-www-form-urlencoded", urllib.parse.urlencode({"password": odd}))),
            lambda: entry(AT, "POST", "https://a.example/", posted=("application/json", json.dumps({"a": [{"secret": odd}]}, ensure_ascii=dice.random() < .5)), body=json.dumps({"echo": odd})),
            lambda: entry(AT, "GET", "https://a.example/", [("x-auth-token", odd)], body=f"보낸 값은 {odd} 입니다", mime="text/plain"),
        ])())
    cleaned = json.loads(clean_har(har_text(rows))[0])
    flat = json.dumps(cleaned, ensure_ascii=False)
    for odd in secrets:
        assert not any(json.dumps(form, ensure_ascii=False)[1:-1] in flat for form in (odd, urllib.parse.quote_plus(odd), json.dumps(odd)[1:-1]))


@pytest.mark.parametrize("text", ["", "안녕", "{}", '{"log": 3}', '{"log": {"entries": 3}}', "[" * 100_000])
def test_not_har(text):
    with pytest.raises(ValueError):
        look_har(text)


def test_case_file():
    looked = look_har(sent_file())
    assert tool_for_text(sent_file()) == "har_tool" and titles(sent_file())["로그인 토큰이 들어 있음"] == "높음"
    assert sum(row[0] == "메일 주소" for row in looked.rows) == len(BUYERS) and any("x-session-token" in f.proof[0] for f in looked.findings)


def test_page():
    client = create_app(progress_path=None).test_client()
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/har", data={"csrf_token": "t", "sample": "full"}).text
    assert "입력한 비밀번호가 그대로 들어 있음" in page and "spring-rain" not in page
    got = client.post("/tools/har", data={"csrf_token": "t", "make": "full", "text": sample_har()})
    assert "cleaned.har" in got.headers["Content-Disposition"] and "REDACTED-PASSWORD-1" in got.text and "spring-rain" not in got.text
    assert "HAR 파일이 아니거나" in client.post("/tools/har", data={"csrf_token": "t", "make": "full", "text": "x"}).text


def lines(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "recordall"]


@pytest.mark.parametrize("lang,code,line", [
    ("js", "Sentry.init({\n  sendDefaultPii: true,\n});", 2), ("js", "rrweb.record({ emit, maskAllInputs: false });", 1), ("js", "datadogRum.init({\n  applicationId: a,\n  defaultPrivacyLevel: 'allow',\n});", 3),
    ("js", "posthog.init(k, { session_recording: { maskInputOptions: { email: true, password: false } } });", 1), ("html", '<form action="/a">\n<textarea name="story" data-hj-allow></textarea></form>', 2),
    ("python", "sentry_sdk.init(\n    dsn=d,\n    send_default_pii=True,\n)", 3), ("ruby", "Sentry.init do |config|\n  config.send_default_pii = true\nend", 2), ("php", "<?php\n\\Sentry\\init([\n  'send_default_pii' => true,\n]);", 3),
    ("java", "Sentry.init(options -> {\n  options.setSendDefaultPii(true);\n});", 2), ("kotlin", "SentryAndroid.init(this) { options ->\n  options.isSendDefaultPii = true\n}", 2), ("cs", "b.UseSentry(o =>\n{\n  o.SendDefaultPii = true;\n});", 3),
    ("go", "package a\nvar o = sentry.ClientOptions{\n\tSendDefaultPII: true,\n}", 3), ("swift", "SentrySDK.start { options in\n  options.sendDefaultPii = true\n}", 2),
])
def test_record_all(lang, code, line):
    assert lines(code, lang) == [line]


@pytest.mark.parametrize("lang,code", [
    ("js", "Sentry.init({ sendDefaultPii: false, integrations: [Sentry.replayIntegration({ maskAllInputs: true })] });"), ("js", "// maskAllInputs: false"), ("js", "const maskAllInputs = options.maskAllInputs ?? true;"),
    ("js", "datadogRum.init({ defaultPrivacyLevel: 'mask-user-input' });"), ("python", "sentry_sdk.init(dsn=d)  # send_default_pii=True"), ("html", '<p data-clarity-unmask="true">안내</p>'),
])
def test_record_quiet(lang, code):
    assert lines(code, lang) == []


def test_help_examples_are_quiet():
    for lang, good in HELP["recordall"][4].items():
        assert lines(good, lang) == []
