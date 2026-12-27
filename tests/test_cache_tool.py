"""캐시의 규칙과 살펴보기, 한 사람의 답을 모두에게 저장하게 한 코드. 규칙의 기대값은 진짜 크로미움 159와 nginx 1.24에서 본 것이다."""

from datetime import datetime, timezone

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.cache_rules import ASKS, FOREVER, FRESH, NEVER, Reply, browser, nginx, shared
from lab.cache_tool import SAMPLE, look_cache, spell
from lab.case_study79 import TRAFFIC
from lab.code_base import HELP
from lab.code_check import check_code

NOW = datetime(2028, 9, 11, 5, 0, tzinfo=timezone.utc)
CC = "Cache-Control"


def reply(*headers, status=200, asked=(), method="GET"):
    return Reply(method, list(asked), status, list(headers), "https://a.example/x")


@pytest.mark.parametrize("headers, status, state, seconds", [
    ([(CC, "max-age=600")], 200, FRESH, 600), ([(CC, "no-store")], 200, NEVER, 0), ([(CC, "no-cache")], 200, ASKS, 0), ([(CC, "private, max-age=60")], 200, FRESH, 60),
    ([(CC, 'max-age="600"')], 200, ASKS, 0), ([(CC, "max-age=600"), ("Pragma", "no-cache")], 200, ASKS, 0), ([(CC, "max-age=600"), ("Vary", "*")], 200, ASKS, 0),
    ([(CC, "max-age=600"), ("Age", "100")], 200, FRESH, 500), ([], 301, FRESH, FOREVER), ([], 302, ASKS, 0), ([(CC, "s-maxage=600")], 200, ASKS, 0),
])
def test_what_the_browser_keeps(headers, status, state, seconds):
    kept = browser(reply(*headers, status=status), NOW)
    assert (kept.state, kept.seconds) == (state, seconds)


@pytest.mark.parametrize("headers, asked, state", [
    ([(CC, "max-age=600")], [], FRESH), ([(CC, "private, max-age=600")], [], NEVER), ([(CC, "max-age=600")], [("Authorization", "Bearer a")], NEVER),
    ([(CC, "public, max-age=600")], [("Authorization", "Bearer a")], FRESH), ([(CC, "s-maxage=600")], [("Authorization", "Bearer a")], FRESH),
    ([(CC, "max-age=600")], [("Cookie", "sid=a")], FRESH), ([(CC, "max-age=600"), ("Set-Cookie", "sid=a")], [], FRESH), ([(CC, "no-store")], [], NEVER), ([(CC, "max-age=0, s-maxage=60")], [], FRESH),
])
def test_what_a_shared_cache_keeps(headers, asked, state):
    assert shared(reply(*headers, asked=asked), NOW).state == state


@pytest.mark.parametrize("headers, asked, state", [
    ([(CC, "max-age=600")], [], FRESH), ([(CC, "max-age=600"), ("Set-Cookie", "sid=a")], [], NEVER), ([(CC, "max-age=600")], [("Authorization", "Bearer a")], FRESH),
    ([], [], NEVER), ([(CC, "private, max-age=600")], [], NEVER), ([(CC, "no-store"), ("X-Accel-Expires", "60")], [], FRESH), ([(CC, "max-age=600"), ("Vary", "*")], [], NEVER),
])
def test_what_nginx_keeps(headers, asked, state):
    assert nginx(reply(*headers, asked=asked), NOW).state == state


def talk(*answer, path="/", cookie="", status=200, more=()):
    return "\n".join([f"GET {path} HTTP/1.1", "Host: www.shop.example", *([f"Cookie: {cookie}"] if cookie else []), *more, "", f"HTTP/1.1 {status} X", *answer, "", ""])


def found(text):
    return {f.title: f.severity for f in look_cache(text).findings}


@pytest.mark.parametrize("text, title, severity", [
    (talk(f"{CC}: public, max-age=300", "Set-Cookie: sid=abc"), "한 사람의 답을 모두에게 저장하게 함", "높음"),
    (talk(f"{CC}: max-age=300", cookie="sid=abc"), "한 사람의 답을 모두에게 저장하게 함", "중간"),
    (talk(f"{CC}: max-age=300", "X-Cache: HIT", "Set-Cookie: sid=abc"), "저장해 둔 답이 로그인한 사람에게 나감", "높음"),
    (talk(f"{CC}: max-age=300", "CF-Cache-Status: HIT", cookie="sid=abc"), "저장해 둔 답이 로그인한 사람에게 나감", "중간"),
    (talk("Content-Type: text/html", "X-Cache: HIT", path="/me/orders/a.css", cookie="sid=abc"), "파일처럼 보이는 주소의 로그인 화면", "높음"),
    (talk(f"{CC}: no-cache", path="/mypage"), "`no-cache`를 저장 금지로 여김", "낮음"),
    (talk("Content-Type: text/html", path="/mypage"), "로그인한 화면이 브라우저에 남음", "낮음"),
    (talk(f"{CC}: max-age=60", "Access-Control-Allow-Origin: https://b.example"), "`Vary: Origin`이 없음", "중간"),
    (talk(f"{CC}: max-age=60", status=500), "오류 화면을 저장하게 함", "중간"),
    (talk("Location: /a", status=301), "지울 때까지 기억하는 이동", "낮음"),
    (talk(f"{CC}: max-age=864000", "Content-Type: text/html"), "화면을 오래 저장함", "낮음"),
    (talk(f'{CC}: max-age="600"'), "브라우저가 읽지 못하는 기간", "낮음"),
])
def test_findings(text, title, severity):
    assert found(text).get(title) == severity


@pytest.mark.parametrize("text", [
    talk(f"{CC}: no-store", "Set-Cookie: sid=abc", path="/mypage", cookie="sid=abc"), talk(f"{CC}: public, max-age=31536000, immutable", "Content-Type: text/javascript", path="/a.js", cookie="sid=abc"),
    talk(f"{CC}: max-age=60", "Vary: Origin", "Access-Control-Allow-Origin: https://b.example"), talk(f"{CC}: no-cache", "Content-Type: text/html"),
    talk(f"{CC}: public, max-age=60", "Set-Cookie: csrf_token=a", "Content-Type: application/json"), talk("Location: /a", f"{CC}: max-age=3600", status=301),
])
def test_quiet_ones(text):
    assert not found(text)


def test_values_are_not_shown_and_empty_ones_are_told():
    looked = look_cache(talk(f"{CC}: public, max-age=9", "Set-Cookie: sid=topsecretvalue", cookie="sid=othersecret", more=["Authorization: Bearer thirdsecret"]))
    assert not any(s in repr(looked) for s in ("topsecretvalue", "othersecret", "thirdsecret"))
    for text in ("", "안녕", "GET / HTTP/1.1\nHost: a.example\n"):
        with pytest.raises(ValueError):
            look_cache(text)
    assert [spell(n) for n in (5, 600, 7200, 31536000, FOREVER)] == ["5초", "10분", "2시간", "365일", "지울 때까지"]


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/cache").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/cache", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "누가 저장하나" in page and "sev-높음" in page
    assert tool_for_text(SAMPLE) == tool_for_text(TRAFFIC) == tool_for_file("a.txt", SAMPLE.encode()) == "cache_tool"
    assert tool_for_text("HTTP/1.1 200 OK\nCache-Control: max-age=60\nAge: 3\n") != "cache_tool"


@pytest.mark.parametrize("lang, bad", [
    ("python", "@app.get('/me')\n@login_required\ndef me():\n    r = make_response(show())\n    r.headers['Cache-Control'] = 'public, max-age=60'\n    return r\n"),
    ("python", "@cache_page(60)\n@login_required\ndef me(request):\n    return show(request.user)\n"),
    ("js", "app.get('/me', (req, res) => {\n  res.set('Cache-Control', 'public, max-age=60');\n  res.json(find(req.session.user));\n});\n"),
    ("php", "<?php\nfunction me() {\n  header('Cache-Control: public, max-age=60');\n  echo json_encode(find($_SESSION['id']));\n}\n"),
    ("java", "@GetMapping(\"/me\")\npublic ResponseEntity<Me> me(@AuthenticationPrincipal User user) {\n    return ResponseEntity.ok().cacheControl(CacheControl.maxAge(60, TimeUnit.SECONDS).cachePublic()).body(find(user));\n}\n"),
    ("go", "func me(w http.ResponseWriter, r *http.Request) {\n\tu := currentUser(r)\n\tw.Header().Set(\"Cache-Control\", \"public, max-age=60\")\n\tshow(w, u)\n}\n"),
    ("ruby", "def me\n  expires_in 1.minute, public: true\n  render json: current_user\nend\n"),
    ("cs", "[HttpGet(\"/me\")]\n[Authorize]\n[ResponseCache(Duration = 60, Location = ResponseCacheLocation.Any)]\npublic IActionResult Me() {\n    return Ok(Find(User.Identity.Name));\n}\n"),
])
def test_code_that_shares_one_persons_answer(lang, bad):
    keys = [i.key for i in check_code(bad, lang).issues]
    assert keys.count("sharedcache") == 1, keys
    good = HELP["sharedcache"][4][lang]
    assert "sharedcache" not in [i.key for i in check_code(good, lang).issues]


@pytest.mark.parametrize("lang, fine", [
    ("python", "@cache_page(60)\ndef books(request):\n    return show()\n\n\n@login_required\ndef me(request):\n    return show(request.user)\n"),
    ("python", "@login_required\n@cache_control(private=True, max_age=60)\ndef me(request):\n    return show(request.user)\n"),
    ("js", "app.get('/books', (req, res) => {\n  res.set('Cache-Control', 'public, max-age=60');\n  res.json(books);\n});\napp.get('/me', (req, res) => {\n  res.set('Cache-Control', 'no-store');\n  res.json(req.session.user);\n});\n"),
    ("ruby", "def index\n  expires_in 1.hour, public: true\nend\n\ndef me\n  render json: current_user\nend\n"),
])
def test_code_that_is_fine(lang, fine):
    assert "sharedcache" not in [i.key for i in check_code(fine, lang).issues]
