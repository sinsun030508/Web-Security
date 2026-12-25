import base64
import hashlib
import hmac
import io
import json
import time

from test_pcap_auto import ATTACK, client  # noqa: F401

from lab.token_tool import read_tokens


def b64(value):
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def jwt(body, key="long-random-key-0f9a", head=None):
    start = f"{b64(head or {'alg': 'HS256'})}.{b64(body)}"
    return start + "." + b64(hmac.new(key.encode(), start.encode(), hashlib.sha256).digest())


def problems(text):
    token, = read_tokens(text)
    return " ".join(i[1] for i in token.issues)


def test_jwt():
    soon = time.time() + 600
    assert problems(jwt({"sub": 1, "exp": soon})) == ""
    assert "흔한 값(`secret`)" in problems("Authorization: Bearer " + jwt({"exp": soon}, "secret"))
    text = problems("token=" + jwt({"password": "x"}, head={"alg": "none"}))
    assert "서명이 없습니다" in text and "끝나는 때" in text and "누구나 읽을 수" in text
    token, = read_tokens(jwt({"exp": 1000, "이름": "앨리스"}))
    assert "앨리스" in token.parts[1][1] and "이미 지남" in token.parts[2][1]
    assert "30일" in problems(jwt({"exp": time.time() + 9e6}))
    for odd in (jwt({"exp": 1e300}), jwt({"exp": "내일"}), jwt({"exp": True}), "eyJ.eyJ.x", b64([1]) + "..", "eyJ" + "é" * 9 + ".a.b"):
        read_tokens(odd)


def test_flask_session(client):  # noqa: F811
    client.get("/page")
    cookie = client.get_cookie("session").value
    token, = read_tokens("session=" + cookie)
    assert token.kind == "Flask 세션" and client.token in token.parts[0][1]


def test_plain_cookies():
    found = {t.name: t for t in read_tokens("Cookie: sid=1041; role=user; theme=dark; data=" + b64({"admin": 0}) + "; id=" + "a" * 32)}
    assert "추측" in found["sid"].issues[0][1] and "권한" in found["role"].issues[0][1]
    assert not found["theme"].issues and found["data"].kind == "Base64로 적은 JSON" and "MD5" in found["id"].parts[0][1]
    assert [t.name for t in read_tokens("Set-Cookie: a=12345; Path=/; HttpOnly; SameSite=Lax")] == ["a"]


def test_page_and_links(client):  # noqa: F811
    page = client.post("/tools/token", data={"csrf_token": client.token, "text": "role=<script>"}).text
    assert "권한을 쿠키에" in page and "<script>" not in page
    assert "읽을 수 있는 값이 없습니다" in client.post("/tools/token", data={"csrf_token": client.token, "text": "x"}).text
    assert client.get("/tools/token?text=role=admin").text.count("finding") == 0
    lab = client.get("/vulnerable/search").text
    assert "/packets/labs#search" in lab and "/page?url=" in lab
    assert "/packets/labs#" not in client.get("/safe/race").text


def test_printable_reports(client):  # noqa: F811
    resp = client.post("/packets/auto", data={"csrf_token": client.token, "file": (io.BytesIO(ATTACK), "a.pcap")})
    report = client.get(resp.location + "?format=html")
    assert "attachment" in report.headers["Content-Disposition"] and "포트 스캔 의심" in report.text
    assert "practice-pass" not in report.text and "<script>alert" not in report.text
    page = client.post("/page", data={"csrf_token": client.token, "format": "html", "html": "<form method=post></form>"}).text
    assert "CSRF 토큰이 없는 폼" in page and "&lt;form method=post&gt;" in page
