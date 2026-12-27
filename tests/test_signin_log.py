"""회사 계정의 로그인 기록 분석을 확인한다. 이름과 주소는 모두 지어낸 것이다."""

import json

import pytest

from lab.app import create_app
from lab.any_tool import tool_for_text
from lab.case_study106 import LOG
from lab.code_check import check_code
from lab.signin_log import as_text, is_signin_log, look_signins, sample_signins


def titles(rows):
    return {f.title: f for f in look_signins(rows if isinstance(rows, str) else json.dumps(rows)).findings}


def entra(at, who="mina", ip="203.0.113.7", code=0, city="Seoul", land="KR", spot=(37.6, 127.0), detail="", **more):
    return {"createdDateTime": f"2029-02-09T{at}Z", "userPrincipalName": f"{who}@a.example", "appDisplayName": "Office 365", "ipAddress": ip, "isInteractive": True, "clientAppUsed": "Browser", "status": {"errorCode": code, "additionalDetails": detail},
            "location": {"city": city, "countryOrRegion": land, "geoCoordinates": {"latitude": spot[0], "longitude": spot[1]}}, **more}


def okta(at, kind, result="SUCCESS", why="", who="mina", ip="203.0.113.7", city="Seoul"):
    return {"published": f"2029-02-09T{at}.000Z", "eventType": kind, "actor": {"alternateId": f"{who}@a.example", "type": "User"}, "client": {"ipAddress": ip, "geographicalContext": {"city": city, "country": "South Korea"}}, "outcome": {"result": result, "reason": why}, "target": [], "displayMessage": "x", "uuid": "1"}


def google(at, name, who="mina", ip="203.0.113.7", app="login", **values):
    return {"kind": "admin#reports#activity", "id": {"time": f"2029-02-09T{at}.000Z", "applicationName": app}, "actor": {"email": f"{who}@a.example"}, "ipAddress": ip, "events": [{"type": app, "name": name, "parameters": [{"name": k, "value": v} for k, v in values.items()]}]}


def test_sample_tells_the_whole_story():
    looked = look_signins(sample_signins())
    found = {f.title: f.severity for f in looked.findings}
    assert found["비밀번호를 맞히고 끝내 들어온 것으로 보임"] == found["거절하던 2단계 인증을 끝내 승인함"] == found["뺏긴 뒤에 인증 수단을 더한 것으로 보임"] == "높음"
    assert found["비밀번호 하나를 여러 계정에 넣어 봄"] == found["2단계 인증을 묻지 못하는 옛 방식으로 들어옴"] == "중간"
    assert "보고서" in as_text(looked)


def test_device_code_and_far_place():
    found = titles(LOG)
    assert found["기기 코드로 로그인함"].frames == [5] and found["몸이 옮겨 갈 수 없는 두 곳에서 씀"].frames == [6]


def test_quiet_day_has_no_findings():
    rows = [entra(f"0{h}:00:00", who) for h in range(1, 9) for who in ("mina", "juno", "sora")] + [entra("03:10:00", code=50126), entra("03:10:20")]
    assert not titles(rows)


@pytest.mark.parametrize("gap, far", [("01:20:00", True), ("23:00:00", False)])
def test_travel_needs_time(gap, far):
    rows = [entra("01:00:00"), entra(gap, ip="198.51.100.9", city="Paris", land="FR", spot=(48.9, 2.4))]
    assert bool(titles(rows)) is far


def test_one_wrong_push_is_not_fatigue():
    assert not titles([entra("01:00:00", code=500121, detail="MFA denied; user declined the authentication"), entra("01:01:00")])


def test_okta_pushes_and_changes():
    rows = [okta(f"01:0{n}:00", "user.mfa.okta_verify.deny_push", "FAILURE") for n in range(6)] + [okta("01:07:00", "user.authentication.auth_via_mfa"), okta("01:07:05", "user.session.start")]
    assert "거절하던 2단계 인증을 끝내 승인함" in titles(rows)
    assert "2단계 인증을 끔" in titles([okta("01:00:00", "user.mfa.factor.deactivate")])


def test_google_login_and_admin():
    rows = [google(f"01:00:{n:02}", "login_failure", who=f"u{n}") for n in range(12)]
    assert "비밀번호 하나를 여러 계정에 넣어 봄" in titles(rows)


def test_csv_from_the_portal():
    head = "Date (UTC),Request ID,User,Username,Application,IP address,Location,Status,Sign-in error code,Client app"
    text = "\n".join([head] + [f'2029-02-09T01:{n:02}:00Z,x,U,u{n}@a.example,Office 365,203.0.113.7,"Seoul, Seoul, KR",Failure,50126,Browser' for n in range(12)])
    assert is_signin_log(text) and "비밀번호 하나를 여러 계정에 넣어 봄" in titles(text)


def test_known_by_any_tool():
    assert tool_for_text(LOG) == tool_for_text(sample_signins()) == "signin_log"
    for other in ('{"a": 1}', "[]", "eventType, published", '{"Records": [{"eventName": "ConsoleLogin"}]}'):
        assert not is_signin_log(other)


def test_screen_and_together():
    client = create_app(progress_path=None).test_client()
    client.get("/logs/signin")
    with client.session_transaction() as kept:
        token = kept["csrf_token"]
    page = client.post("/logs/signin", data={"csrf_token": token, "sample": "1"}).get_data(as_text=True)
    assert "거절하던 2단계 인증을 끝내 승인함" in page and "계정마다 센 것" in page and "corp.example" not in page
    assert client.post("/logs/signin", data={"csrf_token": token, "log": "hello"}).status_code == 200


@pytest.mark.parametrize("lang, bad, level", [
    ("python", "pyotp.TOTP(key).verify(code, valid_window=10)", "중간"), ("python", "pyotp.TOTP(key).verify(code, valid_window=3)", "낮음"),
    ("js", "authenticator.options = { window: 10 };", "중간"), ("js", "speakeasy.totp.verify({ secret, token, window: 6 });", "중간"),
    ("php", "$google2fa->verifyKey($user->key, $request->input('otp'), 8);", "중간"), ("php", "$google2fa->verifyKeyNewer($user->key, $code, $user->last, 8);", "중간"), ("php", "$this->google2fa->setWindow(8);", "중간"),
    ("java", "new GoogleAuthenticatorConfigBuilder().setWindowSize(21);", "중간"), ("go", "totp.ValidateOpts{Period: 30, Skew: 10}", "중간"), ("ruby", "ROTP::TOTP.new(key).verify(code, drift_behind: 300)", "중간"),
    ("cs", "totp.VerifyTotp(code, out _, new VerificationWindow(10, 10));", "중간"), ("rust", "TOTP::new(Algorithm::SHA1, 6, 10, 30, key)", "중간"),
])
def test_long_codes_are_found(lang, bad, level):
    assert [i.severity for i in check_code(bad, lang=lang).issues if i.key == "otpwindow"] == [level]


@pytest.mark.parametrize("lang, fine", [
    ("python", "pyotp.TOTP(key).verify(code, valid_window=1)"), ("python", "# pyotp valid_window=30"), ("js", "const otpLimit = { window: 60, max: 3 };"), ("js", "const chart = { window: 30 };"),
    ("js", "authenticator.options = { window: [1, 1] };"), ("java", "new GoogleAuthenticatorConfigBuilder().setWindowSize(5);"), ("java", "session.setWindowSize(1024);"), ("ruby", "ROTP::TOTP.new(key).verify(code, drift_behind: 30)"),
])
def test_short_codes_are_fine(lang, fine):
    assert not [i for i in check_code(fine, lang=lang).issues if i.key == "otpwindow"]


def test_fixed_host_is_not_ssrf():
    run = 'app.get("/a", (req, res) => { http.request({ %s }); });'
    keys = [[i.key for i in check_code(run % part, lang="js").issues] for part in ('host: "a.example", path: req.url', "...BACK, path: req.url", 'host: req.query.host, path: "/"', '...BASE, host: req.query.host')]
    assert "ssrf" not in keys[0] + keys[1] and "ssrf" in keys[2] and "ssrf" in keys[3]
