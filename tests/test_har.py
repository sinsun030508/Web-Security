import base64
import hashlib
import io
import json

import pytest
from test_pcap_auto import client  # noqa: F401

from lab.pcap_auto import analyze, as_text
from lab.pcap_reader import CaptureError

PNG = b"\x89PNG\r\n\x1a\n\xff\x00rest"


def entry(url, at=0, method="GET", status=200, body="", mime="text/html", asked=(), replied=(), post=None, **more):
    def pairs(headers):
        return [{"name": n, "value": v} for n, v in headers]
    request = {"method": method, "url": url, "httpVersion": "h2", "headers": pairs(asked)}
    if post:
        request["postData"] = post
    return {"startedDateTime": f"2026-12-25T10:00:{at:02}.000Z", "request": request,
            "response": {"status": status, "httpVersion": "h2", "headers": pairs([("Content-Type", mime), *replied]),
                         "content": {"mimeType": mime, "size": len(body), "text": body}}, **more}


def har(*entries):
    return json.dumps({"log": {"version": "1.2", "entries": list(entries)}}).encode()


def titles(report):
    return {f.title: f for f in report.findings}


def test_attack_and_secrets():
    attack = "<script>alert(1)</script>"
    report = analyze(har(
        entry("https://a.test/login", 5, "POST", post={"mimeType": "application/x-www-form-urlencoded", "text": "id=kim&password=hunter22x"},
              asked=[("Cookie", "session=abcdef123456")], body="hunter22x"),
        entry(f"https://a.test/s?q={attack}", 1, body=f"<p>{attack}</p>",
              replied=[("content-encoding", "br"), ("set-cookie", "session=abcdef123456\nx=1")])), "a.har")
    found = titles(report)
    assert report.from_browser and [m.no for m in report.messages] == [1, 2] and report.messages[0].path == "/s"
    # 본문은 이미 압축이 풀려 있으므로 br이라고 적혀 있어도 읽는다
    assert found["XSS 시도 의심"].verdict == "통했을 가능성 큼"
    assert "비밀번호가 암호화 없이 전송됨" not in found and report.protocols == [("HTTP/2", 2)]
    assert [v for n, v in report.messages[0].reply_headers if n == "set-cookie"] == ["session=abcdef123456", "x=1"]
    text = as_text(report)
    assert "요청: 1" in text and "Wireshark" not in text and "hunter22x" not in text and "abcdef123456" not in text


def test_lost_reply_is_not_called_stored():
    attack = "<img src=x onerror=alert(1)>"
    report = analyze(har(entry(f"https://a.test/s?q={attack}"),
                         entry("https://a.test/help", 1, body="예: &lt;img src=x onerror=alert(1)&gt;")))
    assert titles(report)["XSS 시도 의심"].verdict == "응답만으로는 알 수 없음"


def test_http_password_and_form_params():
    report = analyze(har(entry("http://a.test/login", method="POST", post={
        "mimeType": "multipart/form-data", "params": [{"name": "password", "value": "hunter22x"}, {"name": "f", "fileName": "a"}]})))
    assert "비밀번호가 암호화 없이 전송됨" in titles(report)


def test_websocket():
    report = analyze(har(entry("wss://a.test/chat", status=101, asked=[("cookie", "session=abcdef")], _webSocketMessages=[
        {"type": "send", "time": 1798000000.5, "opcode": 1, "data": '{"text": "<img src=x onerror=alert(1)>"}'},
        {"type": "receive", "time": 1798000001, "opcode": 1, "data": "ok"}])))
    assert [(m.method, m.params) for m in report.messages][1] == ("WS", [("text", "<img src=x onerror=alert(1)>")])
    assert report.messages[1].reply_body == b"ok\n" and "XSS 시도 의심" in titles(report)


def test_files_keep_only_exact_hashes():
    packed = entry("https://a.test/a.png", mime="image/png")
    packed["response"]["content"].update(text=base64.b64encode(PNG).decode(), encoding="base64", size=len(PNG))
    cut = entry("https://a.test/b.png", mime="image/png")
    cut["response"]["content"].update(text=base64.b64encode(PNG[:9]).decode(), encoding="base64", size=99)
    upload = entry("https://a.test/up", method="POST", post={"mimeType": "multipart/form-data; boundary=X", "text":
                   '--X\r\nContent-Disposition: form-data; name="f"; filename="a.php"\r\n\r\n<?php system(1);\r\n--X--\r\n'},
                   asked=[("content-type", "multipart/form-data; boundary=X")])
    report = analyze(har(packed, cut, upload))
    assert [(f.name, f.sha256) for f in report.files] == [
        ("a.png", hashlib.sha256(PNG).hexdigest()), ("b.png", ""), ("a.php", "")]
    assert "웹셸 업로드 의심" in titles(report)


@pytest.mark.parametrize("data", [b"{", b'{"log": 1}', b'{"log": {"entries": []}}', b"{" * 5000, b'{"a":' * 90_000,
                                  har(entry("data:text/html,a"), entry("http://[bad"), entry("http://a.test:99999/"))])
def test_broken(data):
    with pytest.raises(CaptureError):
        analyze(data)


def test_wrong_types_do_not_crash():
    odd = [None, 1, "x", [], {}, [None], {"a": 1}, "\ud800", -1, 10**400]
    for value in odd:
        for place in ("startedDateTime", "response", "_webSocketMessages"):
            analyze(har({**entry("https://a.test/"), place: value}))
        for side in ("request", "response"):
            for name in ("headers", "postData", "content", "status", "httpVersion", "method"):
                one = entry("https://a.test/?q=1")
                one[side][name] = value
                analyze(har(one))
        for name in ("text", "size", "encoding"):
            one = entry("https://a.test/")
            one["response"]["content"][name] = value
            analyze(har(one))


def test_pages(client):  # noqa: F811
    data = har(entry("https://a.test/s?q=<script>alert(1)</script>", body="<form method=post><script>alert(1)</script>"))
    resp = client.post("/packets/auto", data={"csrf_token": client.token, "file": (io.BytesIO(data), "a.har")})
    page = client.get(resp.location).text
    assert "요청 1번 대화 보기" in page and "이 캡처로 문제 풀기" not in page and "Wireshark에서 확인" not in page
    assert client.get(resp.location + "/quiz").status_code == 404
    assert client.get(resp.location + "/rules").status_code == 200
    assert "Wireshark" not in client.get(resp.location + "/talk/1").text
    assert "CSRF 토큰이 없는 폼" in client.get(resp.location + "/page/1").text
    assert client.get(resp.location + "?format=html").status_code == 200


def test_all_pages_at_once(client):  # noqa: F811
    form = "<title>{}</title><form method=post action=/x><input name=a></form>"
    data = har(entry("https://a.test/one", 1, body=form.format("옛것")), entry("https://a.test/one", 2, body=form.format("새것")),
               entry("https://a.test/two", 3, body=form.format("둘")), entry("https://a.test/lost", 4),
               entry("https://a.test/a.js", 5, body="<form method=post>", mime="text/javascript"))
    resp = client.post("/packets/auto", data={"csrf_token": client.token, "file": (io.BytesIO(data), "a.har")})
    assert "담긴 페이지 모두 분석" in client.get(resp.location).text
    page = client.get(resp.location + "/pages").text
    assert "페이지 2개에서" in page and page.count("CSRF 토큰이 없는 폼") == 1 and "새것" in page and "옛것" not in page
    assert "1개는 내용이 기록에 없거나" in page
    assert client.get(resp.location + "/page/2").status_code == 200
    assert client.get("/packets/auto/report/none/pages").status_code == 404
