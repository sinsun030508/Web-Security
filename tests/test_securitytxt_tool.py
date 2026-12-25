from datetime import datetime, timedelta, timezone

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_text
from lab.securitytxt_tool import SAMPLES, as_contact, look_file, make_file, sample_text

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
GOOD = "Contact: mailto:security@shop.example\nExpires: 2027-06-30T23:59:59+09:00\n"


def titles(text):
    return [i.title for i in look_file(text, NOW).issues]


def test_good_files_are_quiet():
    assert titles(GOOD) == [] and look_file(GOOD, NOW).left == 186
    assert titles("\ufeff# 설명\r\n" + GOOD.replace("\n", "\r\n").replace("Contact", "CONTACT")) == []
    more = "Contact: https://a.example/r\nContact: tel:+82-2-123-4567\nEncryption: openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f\nPreferred-Languages: ko, en-US\nCanonical: https://a.example/.well-known/security.txt\nHiring: https://a.example/jobs\nBug-Bounty: False\nCSAF: https://a.example/.well-known/csaf/provider-metadata.json\n"
    assert titles(more + GOOD) == []
    signed = f"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{GOOD}-----BEGIN PGP SIGNATURE-----\n\niQIzBAEBCg==\n-----END PGP SIGNATURE-----\n"
    assert titles(signed) == [] and look_file(signed, NOW).signed and len(look_file(signed, NOW).rows) == 2


@pytest.mark.parametrize("text, title", [
    ("Expires: 2027-06-30T23:59:59Z", "연락할 곳이 없음"),
    ("Contact: mailto:a@b.example", "끝나는 날이 없음"),
    (GOOD.replace("2027", "2025"), "끝나는 날이 지남"),
    (GOOD.replace("2027-06-30", "2027-01-05"), "곧 끝남"),
    (GOOD.replace("2027", "2030"), "끝나는 날이 너무 멂"),
    (GOOD.replace("T23:59:59+09:00", ""), "끝나는 날을 읽을 수 없음"),
    (GOOD.replace("2027-06-30", "2027-02-30"), "끝나는 날을 읽을 수 없음"),
    (GOOD.replace("2027-06-30", "0001-01-01"), "끝나는 날이 지남"),
    (GOOD.replace("+09:00", "+99:00"), "끝나는 날을 읽을 수 없음"),
    (GOOD + "Expires: 2027-07-30T23:59:59Z", "Expires가 두 번 나옴"),
    (GOOD.replace("mailto:", ""), "연락처 앞의 종류가 빠짐"),
    (GOOD.replace("mailto:", "mailto: "), "잘못된 메일 주소"),
    (GOOD.replace("mailto:security@shop.example", "http://a.example/r"), "암호화하지 않는 신고 주소"),
    (GOOD.replace("mailto:security@shop.example", "https://[a"), "잘못된 주소"),
    (GOOD.replace("mailto:security@shop.example", "게시판"), "연락처로 읽을 수 없음"),
    (GOOD.replace("Contact: ", "Contact:"), "콜론 뒤에 빈칸이 없음"),
    (GOOD + "Encryption: http://a.example/k", "암호화하지 않는 주소"),
    (GOOD + "Encryption: -----BEGIN PGP PUBLIC KEY BLOCK-----", "키를 파일에 직접 적음"),
    (GOOD + "Canonical: https://a.example/", "진짜 주소가 이 파일을 가리키지 않음"),
    (GOOD + "Acknowledgements: https://a.example/", "표준에 없는 이름"),
    (GOOD + "Preferred-Languages: 한국어", "언어 표시가 잘못됨"),
    (GOOD + "Policy:", "값이 비어 있음"),
    (GOOD + "연락 주세요", "읽을 수 없는 줄"),
])
def test_problems(text, title):
    assert titles(text) == [title]


def test_made_file_passes_its_own_check():
    form = {"contact": "security@shop.example\r\n02 (123) 4567\r\nhttps://shop.example/r", "until": "2027-10-01", "languages": "ko,en", "site": "https://Shop.example/", "policy": "https://shop.example/p", "encryption": "https://shop.example/k"}
    made, wrong = make_file(form, NOW)
    assert not wrong and titles(made) == []
    assert "Contact: mailto:security@shop.example\nContact: tel:02-123-4567\n" in made and "Canonical: https://shop.example/.well-known/security.txt" in made
    assert titles(make_file({"contact": "a@b.example"}, NOW)[0]) == []


@pytest.mark.parametrize("change", [
    {"contact": ""}, {"contact": "나"}, {"contact": "http://a.example"}, {"contact": "a@b.example\n" * 6}, {"until": "2026-01-01"}, {"until": "2029-01-01"}, {"until": "x"},
    {"languages": "한국어"}, {"site": "a.example/x"}, {"site": "a.example\nContact: mailto:evil@x.example"}, {"policy": "http://a.example"}, {"policy": "https://a.example\nContact: mailto:evil@x.example"}, {"encryption": "javascript:1"},
])
def test_wrong_input_makes_nothing(change):
    made, wrong = make_file({"contact": "a@b.example", "until": "2027-10-01"} | change, NOW)
    assert not made and len(wrong) == 1


def test_contact_shapes():
    assert as_contact("MAILTO:a@b.example") == "mailto:a@b.example" and as_contact("+82 10-0000-0000") == "tel:+82-10-0000-0000" and as_contact("a@b") == ""


def test_page_and_any_tool(client):  # noqa: F811
    path = "/tools/securitytxt"
    assert "정해진 자리" in client.get(path).text
    old = send(client, path, sample="old").text
    assert all(t in old for t in ("끝나는 날이 지남", "연락처 앞의 종류가 빠짐", "Acknowledgments", "읽을 수 없는 줄"))
    assert "고칠 곳을 찾지 못했습니다" in send(client, path, sample="good").text
    made = send(client, path, make="1", contact="<b>@x.example").text
    assert "<b>@x" not in made and "만든 파일" not in made
    soon = (datetime.now(timezone.utc) + timedelta(days=60)).strftime("%Y-%m-%d")
    assert f"Expires: {soon}T23:59:59+09:00" in send(client, path, make="1", contact="security@shop.example", until=soon).text
    assert "찾지 못했습니다" in send(client, path, text="안녕하세요").text
    assert all(tool_for_text(sample_text(k)) == "securitytxt_tool" for k in SAMPLES)
    assert tool_for_text("HTTP/1.1 200 OK\nExpires: 0\nX-Frame-Options: DENY") == "header_tool"
