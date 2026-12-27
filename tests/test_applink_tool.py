"""앱 연결 파일 살펴보기, 링크로 받은 값으로 바로 실행하는 앱 코드 검사."""

import json

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.applink_tool import LINKS, LOGIN, PUBLIC_KEYS, SAMPLES, colons, fits, is_applink, look_applink, made_print, made_statement
from lab.case_study136 import LINKED, SIGNED
from lab.code_base import HELP
from lab.code_check import check_code

OPEN_KEY = next(iter(PUBLIC_KEYS))


def told(text, address=""):
    looked = look_applink(text, address)
    return [(f.severity, f.title) for f in looked.findings], looked


def android(*rows):
    return json.dumps(list(rows))


def test_open_key():
    found, looked = told(SAMPLES["android"][1])
    assert found == [("높음", "누구나 서명할 수 있는 열쇠를 믿음"), ("낮음", "시험용으로 보이는 앱에도 맡김")]
    assert "리액트 네이티브" in looked.findings[0].proof[0] and [a.name for a in looked.apps if a.login] == ["kr.shop.app", "kr.shop.app.staging"]
    # 비밀번호를 맡기지 않았으면 한 단계 낮고, 비밀번호 이야기도 하지 않는다
    found, looked = told(android(made_statement("kr.a.b", [OPEN_KEY.lower()], LINKS)))
    assert found == [("중간", "누구나 서명할 수 있는 열쇠를 믿음")] and "비밀번호 관리자" not in looked.findings[0].why


def test_relations_in_two_rows_are_one_app():
    _found, looked = told(android(made_statement("kr.a.b", [made_print("x")], LINKS), made_statement("kr.a.b", [made_print("x"), made_print("y")], LOGIN)))
    assert len(looked.apps) == 1 and looked.apps[0].kinds == [LINKS, LOGIN] and len(looked.apps[0].prints) == 2


def test_shapes_that_do_not_work():
    found, looked = told(android(made_statement("kr.a.b", [made_print("x")[:40]], LINKS), made_statement("com.example.app", [made_print("x")], LINKS)))
    assert found == [("낮음", "예제의 이름이 그대로 남음"), ("낮음", "모양이 맞지 않아 듣지 않을 앱")] and "SHA-1" in looked.findings[1].proof[0]
    assert told('{"webcredentials":{"apps":["kr.shop.app"]}}')[0] == [("낮음", "모양이 맞지 않아 듣지 않을 앱")]
    web = {"relation": [LOGIN], "target": {"namespace": "web", "site": "http://shop.example"}}
    assert told(android(web))[0] == [("중간", "암호화하지 않은 사이트와 비밀번호를 나눔")]


def test_order_of_rules():
    found, looked = told(SAMPLES["apple"][1], "https://shop.example/account/reset/abc")
    assert found == [("중간", "빼려던 주소가 빠지지 않음"), ("낮음", "안에서 쓰는 화면의 주소가 보임")] and "2곳" in looked.notes[0]
    assert looked.answers == [("K7Q2M9X4TB.kr.shop.app", "앱으로 엶", "1번째 '/*'")]
    found, looked = told(SAMPLES["good"][1], "/account/reset/abc")
    assert found == [] and looked.answers[0][1:] == ("앱으로 열지 않음", "1번째 '빼기 /account/reset/*'")
    # 예전 모양의 paths도 순서가 정한다
    old = '{"applinks":{"apps":[],"details":[{"appID":"K7Q2M9X4TB.a.b","paths":["NOT /reset/*","*"]}]}}'
    assert told(old, "/reset/1")[1].answers[0][1] == "앱으로 열지 않음" and told(old, "/a")[1].answers[0][1] == "앱으로 엶" and told(old)[0] == []


def test_address_parts():
    def ask(rule, address):
        return told(json.dumps({"applinks": {"details": [{"appIDs": ["K7Q2M9X4TB.a.b"], "components": [rule]}]}}), address)[1].answers[0][1]

    rule = {"/": "/help/*", "?": {"articleNumber": "????"}}
    assert [ask(rule, a) for a in ("/help/a?articleNumber=1234&x=1", "/help/a?articleNumber=12345", "/help/a")] == ["앱으로 엶", "앱으로 열지 않음", "앱으로 열지 않음"]
    assert ask({"#": "app"}, "/x#app") == "앱으로 엶" and ask({"/": "/A"}, "/a") == "앱으로 열지 않음" and ask({"/": "/A", "caseSensitive": False}, "/a") == "앱으로 엶"
    assert ask({"/": "/$(lang)/a"}, "/ko/a") == "이 파일만으로는 알 수 없음"
    assert told(android(made_statement("kr.a.b", [made_print("x")], LINKS)), "/a")[1].answers[0][1] == "이 파일만으로는 알 수 없음"


@pytest.mark.parametrize("pattern, value, answer", [("*", "", True), ("/a?", "/a", False), ("/?*", "/ab", True), ("/a*b*c", "/axxbyyc", True), ("/a*b", "/axxbc", False), ("*" * 500 + "z", "a" * 2000, False)])
def test_fits(pattern, value, answer):
    assert fits(pattern, value) is answer


def test_address_value_is_not_shown():
    token = "Zk3" * 12
    looked = look_applink(SAMPLES["good"][1], f"https://shop.example/account/reset/{token}?code={token}#{token}")
    assert token not in str(looked) and looked.tried == "/account/reset/****?code=…#…"


def test_routing_and_errors():
    for _name, text in SAMPLES.values():
        assert is_applink(text) and tool_for_text(text) == "applink_tool"
    assert tool_for_text(LINKED) == "applink_tool" and tool_for_file("apple-app-site-association", SAMPLES["apple"][1].encode()) == "applink_tool" == tool_for_file("assetlinks.json", LINKED.encode())
    for wrong, message in (("", "붙여 넣으세요"), ("<html>", "HTML"), ("{}", "아닌 것 같습니다"), ('{"applinks":{"details":[]}}', "하나도")):
        with pytest.raises(ValueError, match=message):
            look_applink(wrong)
        assert not wrong.startswith(("<", "{}")) or not is_applink(wrong)


def test_case_agrees_with_the_tool():
    found, looked = told(LINKED)
    assert found == [("높음", "누구나 서명할 수 있는 열쇠를 믿음")] and looked.findings[0].proof[0].startswith("kr.bookieum.app.preview")
    assert OPEN_KEY.lower() in SIGNED and colons(OPEN_KEY) in LINKED


def test_screen():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    with app.test_client() as client:
        client.get("/tools/applink")
        with client.session_transaction() as session:
            token = session["csrf_token"]
        page = client.post("/tools/applink", data={"csrf_token": token, "text": LINKED, "address": "/a"}).text
        assert "누구나 서명할 수 있는 열쇠를 믿음" in page and "이 주소를 누르면" in page
        assert 'role="alert"' in client.post("/tools/applink", data={"csrf_token": token, "text": "x"}).text


KOTLIN = """\
class A : Activity() {
    fun open() {
        val link = intent.data ?: return
        val to = link.getQueryParameter("to")
        %s
    }
}
"""


@pytest.mark.parametrize("row, hit", [
    ("bank.transferTo(to, 100)", True), ("bank.transferTo(savedAccount, 100)", False), ("showProduct(to)", False),
    ("AlertDialog.Builder(this).setPositiveButton(\"ok\") { _, _ -> bank.transferTo(to, 100) }.show()", False),
    ("startActivity(Ask.of(to)); bank.transferTo(to, 0)", False), ("// bank.transferTo(to, 100)", False)])
def test_linkact_kotlin(row, hit):
    assert [i.key for i in check_code(KOTLIN % row, lang="kotlin").issues if i.key == "linkact"] == ["linkact"] * hit


def test_linkact_java_and_good_examples():
    java = 'class A extends Activity {\n  protected void onNewIntent(Intent intent) {\n    Uri link = intent.getData();\n    String id = link.getQueryParameter("id");\n    api.deleteAccount(id);\n  }\n}\n'
    assert [(i.key, i.line) for i in check_code(java, lang="java").issues if i.key == "linkact"] == [("linkact", 5)]
    # 링크를 받는 곳이 아니라 서버의 주소를 만드는 코드는 아니다
    assert not [i for i in check_code(java.replace("intent.getData()", "Uri.parse(saved)").replace("onNewIntent", "load"), lang="java").issues if i.key == "linkact"]
    for lang, good in HELP["linkact"][4].items():
        assert not [i for i in check_code(good, lang=lang).issues if i.key == "linkact"], lang
