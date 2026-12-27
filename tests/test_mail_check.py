import io
import random

import pytest
from test_pcap_auto import client  # noqa: F401

from lab.mail_check import SAMPLE, fake_brand, read_mail


def mail(body="<p>안녕하세요</p>", sender="Kim <kim@shop.test>", kind="text/html", more=""):
    return read_mail(f"From: {sender}\nSubject: hello\n{more}Content-Type: {kind}; charset=utf-8\n\n{body}".encode())


def titles(found):
    return [i.title for i in found.issues]


def test_sample():
    found = read_mail(SAMPLE.encode())
    assert set(titles(found)) == {
        "이름은 유명한 곳인데 주소가 다름", "유명한 주소를 흉내 낸 보낸 곳", "답장이 다른 곳으로 감", "보낸 곳 확인에 실패함",
        "보이는 주소와 진짜 주소가 다름", "이름 없이 숫자로 된 주소", "문서로 위장한 실행 파일", "읽었는지 알아내는 그림이 있음", "서두르게 만드는 말"}
    assert found.links == [("https://nid.naver.com/login", "hxxp://203[.]0[.]113[.]50/login", True)]
    assert found.path[0].startswith("from pc") and found.checks == [("SPF", "softfail"), ("DKIM", "none"), ("DMARC", "fail")]


@pytest.mark.parametrize("body,title", [
    ('<a href="https://evil.test/">www.shop.test</a>', "보이는 주소와 진짜 주소가 다름"),
    ('<a href="https://shop.test@evil.test/">누르기</a>', "주소 앞부분으로 속이는 링크"),
    ('<a href="https://xn--80ak6aa92e.com/">apple</a>', "다른 나라 글자가 섞인 주소"),
    ('<a href="https://paypa1.com/">결제</a>', "유명한 주소를 흉내 낸 링크"),
    ('<a href="https://bit.ly/x">보기</a>', "줄인 주소"),
    ('<a href="data:text/html,x">보기</a>', "웹 주소가 아닌 링크"),
    ("<form action=https://evil.test><input name=pw></form>", "메일 안에 입력 폼이 있음"),
])
def test_body(body, title):
    assert titles(mail(body)) == [title]


@pytest.mark.parametrize("body", [
    '<a href="https://www.shop.test/a?b=1">shop.test</a> <a href="mailto:a@b.test">a@b.test</a> <a href="#top">위로</a>',
    '<a href="https://nid.naver.com/">naver.com</a> <a href="https://shop.test/">자세히 보기</a>',
    "<style>a{color:red}</style><p>주문한 물건을 보냈습니다.</p>",
])
def test_ordinary_mail_is_quiet(body):
    assert titles(mail(body, more="Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n")) == []


def test_sender_and_brands():
    assert "보낸 사람 이름에 다른 메일 주소가 적혀 있음" in titles(mail(sender='"ceo@shop.test" <x@evil.test>'))
    assert not titles(mail(sender="네이버 <noreply@navercorp.com>"))
    assert fake_brand("naver.com") == fake_brand("mail.naver.com") == fake_brand("shop.test") == fake_brand("apple.com") == ""
    assert fake_brand("naver.com.evil.test") == "naver.com" and fake_brand("rnicrosoft.com") == "microsoft.com"


def attach(name, content="aGVsbG8="):
    return read_mail(('From: a@shop.test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b"\n\n--b\n'
                      f'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="{name}"\n'
                      f"Content-Transfer-Encoding: base64\n\n{content}\n--b--\n").encode())


@pytest.mark.parametrize("name,content,title", [
    ("사진.jpg", "TVqQAAMAAAAEAAAA", ["문서로 위장한 실행 파일"]), ("견적.docm", "aGVsbG8=", ["매크로가 들어갈 수 있는 문서"]),
    ("run.js", "aGVsbG8=", ["열면 실행되는 첨부 파일"]), ("login.html", "aGVsbG8=", ["웹 페이지 첨부 파일"]), ("견적.pdf", "JVBERi0=", []),
])
def test_attachments(name, content, title):
    found = attach(name, content)
    assert titles(found) == title and found.files[0][0] == name and len(found.files[0][3]) == 64


def test_broken_mail_does_not_crash():
    dice = random.Random(5)
    for _ in range(300):
        data = bytearray(SAMPLE.encode())
        for _ in range(dice.randint(1, 40)):
            data[dice.randrange(len(data))] = dice.choice(b'\x00\xff<>@"\n:;=[]')
        try:
            read_mail(bytes(data))
        except ValueError:
            pass
    for data in (b"just text", b"From: a@b.test\n" + b"Received: a\n" * 50_000, b"From: a@b.test\n\n" + b"--b\n" * 6_000):
        with pytest.raises(ValueError):
            read_mail(data)


def test_page(client):  # noqa: F811
    def send(**data):
        return client.post("/tools/mail", data={"csrf_token": client.token, **data})
    page = send(sample="1").text
    assert "조심할 점 9가지" in page and "hxxp://203[.]0" in page and 'href="http://203' not in page
    assert "조심할 점" in send(file=(io.BytesIO(SAMPLE.encode()), "a.eml")).text
    assert send(text="").status_code == 400 and send(text="hello").status_code == 400
    assert client.get("/tools/mail").status_code == 200


@pytest.mark.parametrize("sender,quoted,body,found", [
    ("hanui-pack.example", "hanul-pack.example", "", "이야기하던 상대와 비슷하지만 다른 주소"), ("hanul-pack.test", "hanul-pack.example", "", "이야기하던 상대와 비슷하지만 다른 주소"),
    ("rnodern-pack.example", "modern-pack.example", "", "이야기하던 상대와 비슷하지만 다른 주소"), ("hanul-pack.example", "hanul-pack.example", "", ""), ("hanul-pack.example", "mail.hanul-pack.example", "", ""),
    ("hanul-pack.example", "other-shop.example", "", ""), ("abc.example", "abd.example", "", ""),
    ("a.example", "a.example", "이번 달부터 계좌가 변경되었습니다", "입금할 계좌가 바뀌었다는 말"), ("a.example", "a.example", "새 계좌로 보내 주세요", "입금할 계좌가 바뀌었다는 말"),
    ("a.example", "a.example", "please use our new bank account", "입금할 계좌가 바뀌었다는 말"), ("a.example", "a.example", "계좌는 지난번과 같습니다", ""), ("a.example", "a.example", "새 계정으로 로그인하세요", ""),
])
def test_someone_steps_into_the_talk(sender, quoted, body, found):
    mail = read_mail(f"From: x <x@{sender}>\nTo: y@shop.example\nSubject: a\nContent-Type: text/plain; charset=utf-8\n\n{body}\n> 정다온 <x@{quoted}> 님이 씀:\n".encode())
    assert [i.title for i in mail.issues if i.title in ("이야기하던 상대와 비슷하지만 다른 주소", "입금할 계좌가 바뀌었다는 말")] == ([found] if found else [])


@pytest.mark.parametrize("html,found", [
    ('<img src="file://files.example/a.png">', True), ('<img src="\\\\files.example\\a\\b.png">', True), ('<table background="file:////203.0.113.9/a">', True), ('<link href="file://files.example/a.css">', True),
    ('<img src="https://files.example/a.png">', False), ('<img src="file:///C:/a.png">', False), ('<img src="cid:a">', False), ('<img src="//cdn.example/a.png">', False), ('<a href="file://files.example/a">a</a>', False),
])
def test_picture_on_a_file_server(html, found):
    mail = read_mail(f"From: x <x@a.example>\nTo: y@b.example\nSubject: a\nContent-Type: text/html; charset=utf-8\n\n{html}".encode())
    assert ("열기만 해도 윈도우 로그인이 나가는 그림" in [i.title for i in mail.issues]) == found
