"""서버 상태 숫자 살펴보기, 요청 값을 숫자 이름표로 쓰는 코드 검사."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study139 import METRICS
from lab.code_check import check_code
from lab.metrics_tool import GOOD, SAMPLES, is_metrics, look_metrics


def told(text):
    looked = look_metrics(text)
    return {f.title: f.proof for f in looked.findings}, looked


def test_samples():
    found, looked = told(SAMPLES["shop"][1]())
    assert list(found) == ["이름표에 토큰이나 비밀 값이 들어 있음", "이름표로 사람을 알아볼 수 있음", "사업의 숫자가 보임", "우리 시스템의 지도가 됨"]
    assert found["이름표에 토큰이나 비밀 값이 들어 있음"] == ['http_requests_total{path="/reset/****"}'] and "python" in looked.kinds[-1] or "파이썬" in looked.kinds
    assert told(GOOD)[0] == {}


def test_case_metrics():
    found, looked = told(METRICS)
    assert found["이름표로 사람을 알아볼 수 있음"] == ['login_failures_total{user="m****@example.com"}']
    assert "minji@example.com" not in str(looked) and "4,733" not in str(looked)


@pytest.mark.parametrize("line, title", [
    ('x_total{token="a1b2c3d4e5f6a7b8c9d0e1f2"} 1', "이름표에 토큰이나 비밀 값이 들어 있음"),
    ('x_total{api_key="sk_live_abcdef0123456789"} 1', "이름표에 토큰이나 비밀 값이 들어 있음"),
    ('x_total{user="kim@shop.example"} 1', "이름표로 사람을 알아볼 수 있음"),
    ('x_total{path="/reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0"} 1', "이름표에 토큰이나 비밀 값이 들어 있음"),
    ('x_total{client_name="billing"} 1', None), ('x_total{hash_id="3f2a9b1c"} 1', None), ('x_total{route="/"} 1', None)])
def test_labels(line, title):
    text = "# TYPE x_total counter\n" + line + "\n"
    found = told(text)[0]
    assert (title in found) if title else not found


def test_public_samples_are_read():
    assert is_metrics("# HELP a b\n# TYPE a counter\na 1\n") and is_metrics('a{b="c"} 1\n') and not is_metrics("<html><body>로그인</body></html>")
    assert tool_for_text(GOOD) == "metrics_tool" and tool_for_file("metrics.prom", METRICS.encode()) == "metrics_tool"
    for wrong in ("", "<html>", "{}", "hello world\n"):
        with pytest.raises(ValueError):
            look_metrics(wrong)


def test_code_check():
    bad = 'LOGINS.labels(result="ok", user=request.form["email"]).inc()\n'
    assert [i.line for i in check_code(bad, lang="python").issues if i.key == "metriclabel"] == [1]
    good = 'LOGINS.labels(result="ok" if ok else "fail").inc()\nROUTES.labels(route=request.url_rule.rule).inc()\n'
    assert not [i for i in check_code(good, lang="python").issues if i.key == "metriclabel"]


def test_screen():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    with app.test_client() as client:
        client.get("/tools/metrics")
        with client.session_transaction() as session:
            token = session["csrf_token"]
        page = client.post("/tools/metrics", data={"csrf_token": token, "text": METRICS}).text
        assert "이름표로 사람을 알아볼 수 있음" in page and "minji@example.com" not in page
