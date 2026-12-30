"""서비스 워커 살펴보기, 로그인한 사람의 답까지 저장하는 서비스 워커 검사."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study138 import WORKER
from lab.code_base import HELP
from lab.code_check import check_code
from lab.code_swcache import is_worker, uncommented
from lab.worker_tool import GOOD, KEEP_ALL, KILL, SAMPLES, STOLEN, look_worker


def told(text):
    looked = look_worker(text)
    return {f.title: f.proof for f in looked.findings}, looked


def test_samples():
    found, looked = told(KEEP_ALL)
    assert list(found) == ["받은 답을 가리지 않고 모두 저장함", "설치할 때 개인 화면을 미리 저장함", "옛 저장소를 지우는 곳이 없음", "알림에 담긴 주소를 확인 없이 엶"]
    assert found["받은 답을 가리지 않고 모두 저장함"][0].startswith("13행") and found["설치할 때 개인 화면을 미리 저장함"] == ["/mypage"] and dict(looked.facts)["요청을 가로채나"] == "예"
    assert list(told(STOLEN)[0]) == ["보내는 값을 읽어 다른 서버로 또 보냄"] and told(GOOD)[0] == {} and told(KILL)[0] == {}


FETCH = "self.addEventListener('fetch', (event) => {\n  %s\n  event.respondWith(fetch(event.request).then((r) => {\n    caches.open('a').then((c) => c.put(event.request, r.clone()));\n    return r;\n  }));\n});\n"


@pytest.mark.parametrize("row, hit", [
    ("", True), ("if (event.request.method !== 'GET') return;", True), ("if (!event.request.url.startsWith(self.location.origin)) return;", True), ("// if (url.pathname.startsWith('/api')) return;", True),
    ("if (new URL(event.request.url).pathname.startsWith('/api')) return;", False), ("if (event.request.destination !== 'image') return;", False), ("if (!/\\.(js|css)$/.test(event.request.url)) return;", False), ("if (event.request.headers.has('authorization')) return;", False)])
def test_what_is_kept(row, hit):
    assert [i.line for i in check_code(FETCH % row, lang="js").issues if i.key == "swcache"] == [4] * hit


def test_filter_in_another_function():
    text = "self.addEventListener('fetch', (e) => e.respondWith(get(e.request)));\nasync function get(request) {\n  const r = await fetch(request);\n  %sawait (await caches.open('a')).put(request, r.clone());\n  return r;\n}\n"
    assert [i.line for i in check_code(text % "", lang="js").issues if i.key == "swcache"] == [4]
    assert not [i for i in check_code(text % "if (SHELL.includes(request.url)) ", lang="js").issues if i.key == "swcache"]


@pytest.mark.parametrize("where, hit", [("url.pathname.startsWith('/api/')", True), ("/\\/api\\/.*/", True), ("url.pathname.startsWith('/orders/')", True), ("url.pathname === '/api/menu'", False), ("!url.pathname.startsWith('/api/')", False), ("url.pathname.startsWith('/static/')", False)])
def test_workbox_routes(where, hit):
    text = f"import {{ registerRoute }} from 'workbox-routing';\nregisterRoute(({{ url }}) => {where}, new NetworkFirst());\n"
    assert [i.line for i in check_code(text, lang="js").issues if i.key == "swcache"] == [2] * hit
    assert not [i for i in check_code(text.replace("NetworkFirst", "NetworkOnly"), lang="js").issues if i.key == "swcache"]


def test_strangers():
    push = "self.addEventListener('push', show);\n"
    found, _looked = told(push + "importScripts('https://cdn.push.example/sdk.js', '/mine.js');\n")
    assert found == {"바깥의 스크립트를 불러와 실행함": ["2행  cdn.push.example"]}
    assert "실행할 스크립트를 주소에서 고름" in told(push + "const from = new URL(location).searchParams.get('sdk');\nimportScripts(from);\n")[0]
    assert told(push + "importScripts(`${self.location.origin}/sdk.js`);\n")[0] == {}
    assert "보안 헤더를 지우고 돌려줌" in told(push + "headers.delete('Content-Security-Policy');\n")[0]


def test_sending_without_reading_is_calm():
    # 서버에 알림의 구독을 새로 알리거나, 내용을 읽지 않고 통계를 보내는 것
    text = "self.addEventListener('fetch', (event) => {\n  event.waitUntil(fetch('https://stat.example/hit'));\n});\n"
    assert "보내는 값을 읽어 다른 서버로 또 보냄" not in told(text)[0]


def test_comments():
    assert uncommented("a = 'http://x'; // b\n/* c\nd */ e = /\\/\\*/;") == "a = 'http://x'; \n\n e = /\\/\\*/;"


def test_routing_and_errors():
    for _name, text in SAMPLES.values():
        assert is_worker(text) and tool_for_text(text) == "worker_tool"
    assert tool_for_text(WORKER) == "worker_tool" == tool_for_file("sw.js", WORKER.encode())
    for wrong in ("", "document.addEventListener('click', go);", "chrome.runtime.onInstalled.addListener(a);\nself.addEventListener('push', b);"):
        with pytest.raises(ValueError):
            look_worker(wrong)


def test_case_and_card():
    assert "push-metrics.example" in str(told(WORKER)[1].findings)
    assert not [i for i in check_code(HELP["swcache"][4]["js"], lang="js").issues if i.key == "swcache"]


def test_screen():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    with app.test_client() as client:
        client.get("/tools/worker")
        with client.session_transaction() as session:
            token = session["csrf_token"]
        page = client.post("/tools/worker", data={"csrf_token": token, "text": WORKER}).text
        assert "보내는 값을 읽어 다른 서버로 또 보냄" in page and "self.registration.unregister()" in page
