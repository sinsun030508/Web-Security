"""파이어폭스 설정 살펴보기: 적힌 값만 보고, 이메일과 토큰은 화면에 내보내지 않는다."""

import io

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.firefox_tool import SAMPLES, is_firefox, look_firefox, read_prefs


def told(text):
    looked = look_firefox(text)
    return [(f.severity, f.title) for f in looked.findings], looked


def test_the_weak_sample_is_flagged_by_each_setting():
    found, _ = told(SAMPLES["weak"][1])
    assert found == [
        ("높음", "위험한 사이트와 파일을 막는 검사를 끔"),
        ("높음", "옛 TLS(1.0, 1.1)를 허용함"),
        ("높음", "인증서가 폐기되었는지 확인하지 않음"),
        ("높음", "나쁜 확장 프로그램 목록과 서명 검사를 끔"),
        ("높음", "다른 컴퓨터가 브라우저의 개발자 도구로 붙을 수 있음"),
        ("중간", "프록시를 자동으로 찾아 쓰도록 함"),
        ("중간", "모든 사이트 이름 질의를 다른 DNS 서버로 보냄"),
        ("중간", "운영체제에 들어 있는 인증서를 믿음"),
        ("중간", "다른 사이트의 쿠키를 모두 허용함"),
    ]


def test_the_good_sample_has_nothing_to_report():
    found, looked = told(SAMPLES["good"][1])
    assert found == []
    assert "기본값보다 약해진 것은 없습니다" in " ".join(looked.notes)


def test_secrets_and_addresses_stay_off_the_page():
    _, looked = told(SAMPLES["weak"][1])
    shown = " ".join(" ".join(f.proof) for f in looked.findings)
    assert "doh.example.net" in shown
    assert "SECRETVALUE" not in shown and "person@example.com" not in shown and "/dns-query" not in shown


def test_the_last_line_wins_and_comments_do_not_count():
    prefs = read_prefs('user_pref("security.tls.version.min", 1);\nuser_pref("security.tls.version.min", 3);\n// user_pref("security.OCSP.enabled", 0);\n')
    assert prefs == {"security.tls.version.min": 3}
    found, _ = told('user_pref("security.tls.version.min", 1);\nuser_pref("security.tls.version.min", 3);\n// user_pref("security.OCSP.enabled", 0);\n')
    assert found == []


def test_proxy_with_password_style_address_shows_only_the_host():
    found, looked = told('user_pref("network.proxy.type", 2);\nuser_pref("network.proxy.autoconfig_url", "https://u:pw@pac.example.org/x.pac?key=ABCDEF");\n')
    assert found == [("중간", "프록시 설정을 다른 주소에서 받음")]
    assert "pac.example.org" in looked.findings[0].proof[0] and "ABCDEF" not in str(looked.findings[0].proof) and "pw" not in str(looked.findings[0].proof)


def test_known_dns_service_is_not_flagged():
    found, _ = told('user_pref("network.trr.mode", 3);\nuser_pref("network.trr.uri", "https://mozilla.cloudflare-dns.com/dns-query");\n')
    assert found == []


def test_manual_proxy_without_servers_is_quiet_but_with_servers_is_shown():
    assert told('user_pref("network.proxy.type", 1);\n')[0] == []
    found, _ = told('user_pref("network.proxy.type", 1);\nuser_pref("network.proxy.socks", "10.0.0.5");\nuser_pref("network.proxy.socks_remote_dns", false);\n')
    assert [title for _sev, title in found] == ["모든 접속이 정해 둔 프록시 서버를 거침", "프록시를 써도 이름 풀이는 내 컴퓨터에서 함"]


def test_not_firefox_is_refused():
    with pytest.raises(ValueError, match="파이어폭스의 설정 파일이 아닌"):
        look_firefox('{"profile": {"content_settings": {}}}')
    with pytest.raises(ValueError, match="파이어폭스 프로필"):
        look_firefox("   ")
    assert not is_firefox('{"user_pref": 1}') and is_firefox('user_pref("a.b", true);')


def test_text_and_file_reach_the_tool():
    assert tool_for_text(SAMPLES["weak"][1]) == "firefox_tool"
    assert tool_for_file("user.js", SAMPLES["good"][1].encode()) == "firefox_tool"
    assert tool_for_file("prefs.js", SAMPLES["weak"][1].encode()) == "firefox_tool"
    assert tool_for_file("Preferences", b'{"profile": {"content_settings": {"exceptions": {}}}}') == "browser_tool"


def test_page():
    app = create_app(progress_path=None)
    client = app.test_client()
    token = client.get("/tools/firefox").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/firefox", data={"csrf_token": token, "sample": "weak"}).get_data(as_text=True)
    assert "위험한 사이트와 파일을 막는 검사를 끔" in page and "SECRETVALUE" not in page and "person@example.com" not in page
    page = client.post("/tools/firefox", data={"csrf_token": token, "file": (io.BytesIO(b"hi"), "user.js")}, content_type="multipart/form-data").get_data(as_text=True)
    assert "파이어폭스의 설정 파일이 아닌" in page
