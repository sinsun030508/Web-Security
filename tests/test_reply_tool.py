"""API 응답 살펴보기와 회원의 줄을 통째로 돌려주는 코드를 확인한다. 이름과 값은 모두 지어낸 것이다."""

import json
import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study109 import reply
from lab.code_base import HELP
from lab.code_check import check_code
from lab.reply_tool import SAMPLE_ERROR, SAMPLE_ORDER, as_text, look_reply, sample_reviews

HASH, SECRET, SAME, CROWD, ERROR = "비밀번호의 해시를 내보냄", "비밀 값을 내보냄", "다른 사람에게도 똑같은 자료를 줌", "여러 사람의 연락처가 한 응답에 있음", "오류에 서버의 속사정이 실림"


def found(data, other="", kind="other"):
    turn = lambda d: d if isinstance(d, str) else json.dumps(d, ensure_ascii=False)  # noqa: E731
    return {f.title: f.severity for f in look_reply(turn(data), turn(other), kind).findings}


def test_samples():
    assert found(sample_reviews()) == {HASH: "높음", "우리만 볼 칸을 내보냄": "중간", CROWD: "중간"}
    assert found(SAMPLE_ORDER, SAMPLE_ORDER) == {SAME: "높음"} and found(SAMPLE_ERROR) == {ERROR: "중간"}
    text = as_text(look_reply(sample_reviews()))
    assert "reviews[].writer.passwordHash  (4번)" in text and "user0@" not in text and "$2b$" not in text


@pytest.mark.parametrize("data", [
    {"id": 1, "name": "담요", "price": 48000, "hasPassword": True, "password": None, "resetToken": ""}, {"password": "********", "secret_key": "[REDACTED]"}, {"access_token": "abcdef123456", "token_type": "Bearer", "expires_in": 900},
    {"client_secret": "pi_123_secret_456"}, {"emoji": {"salt": "https://a.example/salt.png"}}, [{"id": 3, "email": "a@b.example"}], {"message": "찾지 못했습니다.", "code": 404}, [], 3])
def test_plain_answers_are_quiet(data):
    assert found(data) == {}


@pytest.mark.parametrize("data, title", [
    ({"user": {"passwordDigest": "5f4dcc3b5aa765d61d8327deb882cf99"}}, SECRET), ({"twoFactorSecret": "JBSWY3DPEHPK3PXP"}, SECRET), ([{"api_key": "abcdef0"}, {"api_key": "abcdef1"}], "여러 사람의 토큰이나 코드를 내보냄"), ({"api_key": "abcdef0123"}, "토큰이나 코드를 내보냄"),
    ({"card_number": "4111 1111 1111 1111"}, "주민등록번호나 카드 번호를 통째로 내보냄"), ({"url": "http://pay.internal/x"}, "안쪽 서버의 주소가 보임"), ({"message": 'relation "users" does not exist'}, ERROR), ({"원가": 21000}, "우리만 볼 칸을 내보냄"),
])
def test_each_problem(data, title):
    assert title in found(data)


def test_two_accounts():
    order = json.loads(SAMPLE_ORDER)
    assert "로그인하지 않은 사람에게도 똑같은 자료를 줌" in found(order, order, "none")
    assert found({"id": 1, "name": "담요", "price": 10}, {"id": 1, "name": "담요", "price": 10}) == {}
    assert found(order, "HTTP/1.1 404 Not Found\nContent-Length: 0\n\n") == {}
    assert found(order, {"error": "없음"}) == {}
    assert found({"me": order}, {"me": {"id": 1}, "recent": [order]}) == {"내 자료가 다른 사람의 응답에도 있음": "높음"}


def test_known_by_any_tool():
    for text in (reply(), sample_reviews(), SAMPLE_ERROR):
        assert tool_for_text(text) in ("reply_tool", "header_tool") and (text is SAMPLE_ERROR or tool_for_text(text) == "reply_tool")
    assert tool_for_file("a.json", reply().encode()) == "reply_tool"


def test_long_input_is_quick():
    began = time.perf_counter()
    for text in ("[" * 100_000, json.dumps([{"id": i, "email": f"u{i}@a.example", "t": "at " + "a" * 50} for i in range(25_000)]), json.dumps({"m": "SELECT " + "a " * 200_000}), json.dumps({"m": "/home/" + "a/" * 300_000}), json.dumps([{"password_hash": "$2b$12$" + "a" * 53}] * 15_000)):
        try:
            look_reply(text)
        except ValueError:
            pass
    assert time.perf_counter() - began < 10


def test_screen():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/reply")
    with client.session_transaction() as kept:
        token = kept["csrf_token"]
    for sample in ("reviews", "order", "error"):
        assert 'class="finding"' in client.post("/tools/reply", data={"csrf_token": token, "sample": sample}).get_data(as_text=True)
    page = client.post("/tools/reply", data={"csrf_token": token, "text": SAMPLE_ORDER, "other": SAMPLE_ORDER, "kind": "none"}).get_data(as_text=True)
    assert "로그인하지 않은 사람에게도" in page and "3층" not in page
    assert 'role="alert"' in client.post("/tools/reply", data={"csrf_token": token, "text": "안녕"}).get_data(as_text=True)


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues if i.key == "wholerow"]


@pytest.mark.parametrize("lang, code", [
    ("js", "const user = await User.findById(id);\nres.json(user);"), ("js", 'const { rows } = await db.query("SELECT * FROM users WHERE id = $1", [id]);\nres.json(rows[0]);'), ("js", "res.json(await prisma.user.findMany());"),
    ("python", "return jsonify(user.__dict__)"), ("python", "return JsonResponse(model_to_dict(user))"), ("ruby", "  render json: @user"), ("php", "$s = $db->query('SELECT * FROM users');\necho json_encode($s->fetchAll());"),
])
def test_whole_rows(lang, code):
    assert keys(code, lang) == ["wholerow"]


@pytest.mark.parametrize("lang, code", [
    *HELP["wholerow"][4].items(), ("js", "const user = await User.findOne({ email });\nuser.password = undefined;\nres.json({ user });"), ("js", 'const user = await User.findById(id).select("-password");\nres.json(user);'), ("js", "const posts = await Post.find();\nres.json(posts);"),
    ("python", "return JsonResponse(model_to_dict(user, fields=['name']))"), ("ruby", "  render json: @user, only: [:id]"), ("ruby", "  render json: @post"), ("php", "$s = $db->query('SELECT * FROM users');\n$u = $s->fetch();\nunset($u['password']);\necho json_encode($u);"),
])
def test_chosen_cells(lang, code):
    assert keys(code, lang) == []
