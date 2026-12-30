"""연결된 앱의 권한 살펴보기, 다른 앱의 토큰을 받아 주는 코드 검사."""

import json

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study129 import GRANT
from lab.code_base import HELP
from lab.code_check import check_code
from lab.scope_tool import SAMPLES, is_scope, look_scope
from lab.scope_words import power, sentence

G = "https://www.googleapis.com/auth/"


def titles(text):
    return [(f.severity, f.title) for f in look_scope(text).grants[0].findings]


@pytest.mark.parametrize("scope,level,word", [
    ("https://mail.google.com/", "높음", "모든 메일"), (G + "gmail.readonly", "높음", "읽습니다"), (G + "gmail.send", "중간", "보냅니다"), (G + "gmail.settings.sharing", "높음", "전달"), (G + "drive", "높음", "모든 파일"), (G + "drive.file", "낮음", "이 앱"),
    (G + "calendar.readonly", "중간", "캘린더"), (G + "admin.directory.user", "높음", "관리자"), (G + "admin.directory.user.readonly", "중간", "봅니다"), (G + "cloud-platform", "높음", "클라우드"), (G + "chat.messages.readonly", "높음", "대화"), (G + "never.seen.before", "중간", "모르는"),
    ("Mail.Read", "높음", "메일을 봅니다"), ("Mail.ReadBasic", "중간", "기본"), ("Mail.Send", "중간", "보냅니다"), ("https://graph.microsoft.com/Files.ReadWrite.All", "높음", "파일을"), ("Files.ReadWrite.AppFolder", "낮음", "이 앱이 만든 것만"), ("Sites.Selected", "낮음", "고른 것만"), ("User.Read", "낮음", "내 계정"), ("User.Read.All", "중간", "회사 전체"),
    ("User.ReadWrite.All", "높음", "계정 정보"), ("Directory.ReadWrite.All", "높음", "회사의 계정"), ("RoleManagement.ReadWrite.Directory", "높음", "관리자 역할"), ("MailboxSettings.ReadWrite", "높음", "메일 규칙"), ("IMAP.AccessAsUser.All", "높음", "메일"), ("Policy.Read.B2BManagementPolicy", "중간", "규칙"),
    ("repo", "높음", "비공개"), ("admin:public_key", "높음", "SSH"), ("read:org", "낮음", "봅니다"), ("talk_message", "중간", "카카오톡"), ("channels:history", "높음", "읽습니다"), ("openid", "낮음", "로그인"),
])
def test_meaning(scope, level, word):
    one = power(scope)
    assert one.level == level and word in one.can


def test_not_scopes():
    assert not any(power(w) for w in ("Hello", "System.Out", "app.js", "note:this", "Mail", "read", "https://example.com/auth/drive", "Node.Js"))


def test_mail_app():
    found = titles("openid offline_access Mail.ReadWrite Mail.Send MailboxSettings.ReadWrite")
    assert ("높음", "내 이름으로 메일을 보낼 수 있음") in found and ("높음", "메일 규칙을 바꿀 수 있음") in found and found[-1] == ("중간", "내가 쓰지 않을 때도 계속 접근함")
    assert titles("Mail.Send User.Read") == [("중간", "내 이름으로 메일을 보낼 수 있음")]


def test_narrow_app_is_quiet():
    grant = look_scope(SAMPLES["narrow"][1]).grants[0]
    assert grant.findings == [] and "좁은 권한" in grant.verdict and "믿을 만하다는 뜻은 아닙니다" in grant.notes[0]
    assert titles("openid email offline_access") == []


def test_records():
    looked = look_scope(SAMPLES["company"][1])
    assert len(looked.grants) == 2 and [m[0] for m in looked.makers] == ["microsoft"]
    assert all("지금 끊으세요" in g.verdict for g in looked.grants)
    everyone = next(g for g in looked.grants if g.everyone)
    assert ("높음", "모든 직원을 대신해 허락됨") in [(f.severity, f.title) for f in everyone.findings]
    data = json.dumps({"value": [{"clientId": "a", "consentType": "AllPrincipals", "scope": " User.Read openid"}, {"clientId": "b", "consentType": "Principal", "scope": "Files.Read.All"}]})
    assert [bool(g.findings) for g in look_scope(data).grants] == [True, False] and is_scope(data)
    table = "Id ClientId ConsentType PrincipalId ResourceId Scope\n-- -------- ----------- ----------- ---------- -----\nabc 7d1f40c2-9a53 AllPrincipals  3c9e1d77 Directory.Read.All User.Read"
    assert look_scope(table).grants[0].everyone and is_scope(table)


def test_wrapped_scope_line():
    text = "ClientId    : 7d1f40c2-9a53-4b0e-8c6d-2f5e91a7b304\nConsentType : Principal\nScope       : openid profile offline_access User.Read Calendars.Read Contacts.Re\n              ad Mail.Send\n"
    assert {"Contacts.Read", "Mail.Send"} <= {p.scope for p in look_scope(text).grants[0].powers}


def test_login_address():
    url = "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=hidden-client&redirect_uri=https%3A%2F%2Fa.example%2Fcb&scope=openid%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.readonly&access_type=offline&state=verysecret"
    looked = look_scope(url)
    assert [t for _s, t in titles(url)] == ["내 파일을 모두 볼 수 있음", "내가 쓰지 않을 때도 계속 접근함"] and "hidden-client" not in str(looked) and "verysecret" not in str(looked)
    assert tool_for_text(url) == "sso_tool"


def test_screen_words():
    kinds = titles(SAMPLES["screen"][1])
    assert ("높음", "내 메일을 모두 읽을 수 있음") in kinds and ("높음", "내 파일을 모두 볼 수 있음") in kinds
    english = "Docs Helper wants access to your Google Account\nRead, compose, send, and permanently delete all your email from Gmail\nSee your primary Google Account email address\n"
    assert is_scope(english) and titles(english)[0] == ("높음", "내 메일을 모두 읽을 수 있음")
    assert sentence("See, edit, create, and delete only the specific Google Drive files you use with this app").level == "낮음" and sentence("오늘 점심은 국수입니다") is None
    assert "Zx81kQ93mm" not in str(look_scope("이 앱에서 액세스하려고 합니다\n메일 읽기 Zx81kQ93mm a@b.example\n파일 보기 key=Zx81kQ93mm"))


def test_where_it_goes():
    for _name, text in SAMPLES.values():
        assert tool_for_text(text) == "scope_tool"
    assert tool_for_text(GRANT) == "scope_tool" and tool_for_text("Mail.Read") == "scope_tool"
    for text in ("repo", "user project", "내일 메일 보내기로 했어요. 파일도 확인해 주세요.", "import System.Read\nprint(1)", "openid", "name email phone"):
        assert tool_for_text(text) != "scope_tool"


def test_screen_page_and_errors():
    client = create_app(progress_path=None).test_client()
    page = client.get("/tools/scope").get_data(as_text=True)
    token = page.split('name="csrf_token" value="')[1].split('"')[0]
    for key in SAMPLES:
        assert "앱이 할 수 있는 일" in client.post("/tools/scope", data={"csrf_token": token, "sample": key}).get_data(as_text=True)
    said = client.post("/tools/scope", data={"csrf_token": token, "text": "아무 말"}).get_data(as_text=True)
    assert "권한을 찾지 못했습니다" in said


BAD = {
    "python": 'import requests\nPROFILE = "https://www.googleapis.com/oauth2/v3/userinfo"\n@app.post("/login/google")\ndef login():\n    token = request.json["access_token"]\n    person = requests.get(PROFILE, headers={"Authorization": f"Bearer {token}"}, timeout=5).json()\n    session["member"] = find_member(person["sub"])\n    return jsonify(ok=True)\n',
    "js": 'app.post("/login/naver", async (req, res) => {\n  const answer = await fetch("https://openapi.naver.com/v1/nid/me", { headers: { Authorization: `Bearer ${req.body.accessToken}` } });\n  const person = await answer.json();\n  req.session.member = await findMember(person.response.id);\n  res.json({ ok: true });\n});\n',
    "php": '<?php\n$token = $_POST["access_token"];\n$answer = file_get_contents("https://graph.facebook.com/v23.0/me?fields=id&access_token=" . urlencode($token));\n$person = json_decode($answer, true);\n$_SESSION["member"] = findMember($person["id"]);\n',
    "java": 'class Login {\n  @PostMapping("/login/kakao")\n  Reply login(@RequestParam String accessToken) {\n    KakaoUser user = rest.exchange("https://kapi.kakao.com/v2/user/me", HttpMethod.GET, bearer(accessToken), KakaoUser.class).getBody();\n    return reply(jwt.issue(members.findByKakaoId(user.id())));\n  }\n}\n',
    "cs": '[HttpPost("google")]\npublic async Task<IActionResult> Login([FromBody] LoginRequest request) {\n    client.DefaultRequestHeaders.Authorization = new("Bearer", request.AccessToken);\n    var person = await client.GetFromJsonAsync<Person>("https://www.googleapis.com/oauth2/v3/userinfo");\n    await signIn.SignInAsync(await users.FindByGoogle(person.Sub), false);\n    return Ok();\n}\n',
    "ruby": 'def google\n  person = HTTP.auth("Bearer #{params[:access_token]}").get("https://www.googleapis.com/oauth2/v3/userinfo").parse\n  session[:member_id] = Member.find_by!(google_id: person["sub"]).id\nend\n',
    "go": 'package main\n\nfunc login(w http.ResponseWriter, r *http.Request) {\n\ttoken := r.FormValue("access_token")\n\treq, _ := http.NewRequest("GET", "https://www.googleapis.com/oauth2/v3/userinfo", nil)\n\treq.Header.Set("Authorization", "Bearer "+token)\n\tmember := findMember(ask(req).Sub)\n\tsetSession(w, member)\n}\n',
}
LINE = {"python": 6, "js": 2, "php": 3, "java": 4, "cs": 4, "ruby": 2, "go": 5}


def hits(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "tokenaud"]


@pytest.mark.parametrize("lang", BAD)
def test_token_from_another_app(lang):
    assert hits(BAD[lang], lang) == [LINE[lang]]


@pytest.mark.parametrize("lang,code", [
    ("python", BAD["python"].replace("    person =", '    info = requests.get("https://oauth2.googleapis.com/tokeninfo", params={"access_token": token}, timeout=5).json()\n    if info.get("aud") != CLIENT_ID:\n        abort(401)\n    person =')),
    ("js", 'app.get("/callback", async (req, res) => {\n  const { access_token } = await exchange(req.query.code);\n  const answer = await fetch("https://kapi.kakao.com/v2/user/me", { headers: { Authorization: `Bearer ${access_token}` } });\n  req.session.member = await findMember((await answer.json()).id);\n  res.redirect("/");\n});\n'),
    ("python", "# https://www.googleapis.com/oauth2/v3/userinfo 는 쓰지 않는다\ntoken = request.json['access_token']\nsession['member'] = verify(token)\n"),
])
def test_checked_or_exchanged(lang, code):
    assert hits(code, lang) == []


def test_help_examples_are_clean():
    for lang, good in HELP["tokenaud"][4].items():
        assert hits(good, lang) == []
