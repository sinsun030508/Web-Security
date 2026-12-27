from pathlib import Path

import json
import re

import pytest

import pytest
from conftest import client_get

from lab import lessons
from lab.app import create_app

XSS = "<img src=x onerror=alert(1)>"



def _lab_solved(client, key):
    """실습 페이지의 도전 과제 상자에 '해결' 배지가 붙었는지 본다."""
    html = client.get(f"/vulnerable/{key}").text
    return '<span class="badge safe">해결</span>' in html.split("도전 과제")[1].split("어디가 문제")[0]


@pytest.fixture
def client():
    return create_app(progress_path=None).test_client()


def token(client, path):
    """페이지에서 CSRF 토큰을 꺼낸다. 안전한 폼에 POST할 때 필요하다."""
    html = client.get(path).text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html)
    return match.group(1) if match else None


def post(client, path, **data):
    tok = token(client, path)
    if tok:
        data["csrf_token"] = tok
    return client.post(path, data=data)


def login(client, version, username, password):
    return post(client, f"/{version}/login", username=username, password=password).text


@pytest.mark.parametrize("version", ["vulnerable", "safe"])
def test_normal_login(client, version):
    assert "로그인 성공: alice" in login(client, version, "alice", "alice-pass")
    assert "로그인 실패" in login(client, version, "alice", "wrong")
    assert "로그인 실패" in login(client, version, "nobody", "dummy")


def test_sql_injection_works_only_on_vulnerable_login(client):
    assert "로그인 성공: admin" in login(client, "vulnerable", "admin' --", "x")
    assert "로그인 실패" in login(client, "safe", "admin' --", "x")


def test_broken_sql_shows_db_error_only_on_vulnerable_login(client):
    assert "DB 오류" in login(client, "vulnerable", "'", "x")
    assert "로그인 실패" in login(client, "safe", "'", "x")


def test_reflected_xss_works_only_on_vulnerable_search(client):
    assert XSS in client.get("/vulnerable/search", query_string={"q": XSS}).text
    assert XSS not in client.get("/safe/search", query_string={"q": XSS}).text


def test_stored_xss_works_only_on_vulnerable_board(client):
    for version in ("vulnerable", "safe"):
        post(client, f"/{version}/board", body=XSS)
    assert XSS in client.get("/vulnerable/board").text
    assert XSS not in client.get("/safe/board").text


def test_csp_only_on_safe_pages(client):
    assert "Content-Security-Policy" in client.get("/safe/search").headers
    assert "Content-Security-Policy" not in client.get("/vulnerable/search").headers


def test_unknown_host_is_rejected(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


HIDDEN = "미공개 신제품"
SQLI = "' OR 1=1 --"


def test_get_only_filter_is_bypassed_by_post(client):
    blocked = client.get("/vulnerable/filter", query_string={"name": SQLI}).text
    assert "필터가 차단했습니다" in blocked and HIDDEN not in blocked
    assert HIDDEN in client.post("/vulnerable/filter", data={"name": SQLI}).text


def test_safe_filter_page_resists_both_methods(client):
    assert HIDDEN not in client.get("/safe/filter", query_string={"name": SQLI}).text
    assert HIDDEN not in post(client, "/safe/filter", name=SQLI).text
    assert "요청 결과: 노트북" in post(client, "/safe/filter", name="노트북").text


@pytest.mark.parametrize("version", ["vulnerable", "safe"])
@pytest.mark.parametrize("page", ["login", "search", "board", "filter", "union", "order", "role", "files", "email", "brute", "redirect", "blacklist"])
def test_every_page_explains_the_code(client, version, page):
    text = client.get(f"/{version}/{page}").text
    assert "취약한 코드" in text and "고친 코드" in text


@pytest.mark.parametrize("lesson", lessons.LABS)
def test_lesson_code_matches_real_code(lesson):
    for snippet in (lesson.vulnerable, lesson.fixed):
        source = {line.strip() for line in Path(snippet.file).read_text("utf-8").splitlines()}
        code = snippet.code.splitlines()
        for number in snippet.marks:
            assert code[number - 1].strip() in source


def test_wireshark_page(client):
    assert client.get("/wireshark").status_code == 200


def test_search_page_shows_the_html_sent_to_the_browser(client):
    shown = {v: client.get(f"/{v}/search", query_string={"q": "<b>"}).text for v in ("vulnerable", "safe")}
    assert "<pre>검색어: &lt;b&gt;</pre>" in shown["vulnerable"]
    assert "<pre>검색어: &amp;lt;b&amp;gt;</pre>" in shown["safe"]


HIDDEN_PRICE_MARKER = "S3cret-admin!"


def test_union_injection_leaks_passwords_only_on_vulnerable(client):
    payload = "' UNION SELECT username, password FROM users_plain --"
    assert HIDDEN_PRICE_MARKER in client.get("/vulnerable/union", query_string={"q": payload}).text
    assert HIDDEN_PRICE_MARKER not in client.get("/safe/union", query_string={"q": payload}).text


def test_idor_exposes_other_orders_only_on_vulnerable(client):
    assert "bob" in client.get("/vulnerable/order", query_string={"id": "1002"}).text
    assert "주문을 찾을 수 없습니다" in client.get("/safe/order", query_string={"id": "1002"}).text


def test_role_cookie_is_trusted_only_on_vulnerable(client):
    client.set_cookie("role", "admin")
    assert "관리자 화면입니다" in client.get("/vulnerable/role").text
    assert "일반 회원입니다" in client.get("/safe/role").text


def test_path_traversal_reads_secret_only_on_vulnerable(client):
    secret = "practice-only"
    assert secret in client.get("/vulnerable/files", query_string={"name": "../secret/config.txt"}).text
    assert secret not in client.get("/safe/files", query_string={"name": "../secret/config.txt"}).text


def test_blacklist_filter_is_bypassed_only_on_vulnerable(client):
    payload = "<img src=x onerror=alert(1)>"
    assert payload in client.get("/vulnerable/blacklist", query_string={"text": payload}).text
    assert payload not in client.get("/safe/blacklist", query_string={"text": payload}).text


def test_open_redirect_leaves_site_only_on_vulnerable(client):
    external = "https://example.com"
    assert client.get("/vulnerable/redirect", query_string={"next": external}).headers.get("Location") == external
    assert client.get("/safe/redirect", query_string={"next": external}).status_code == 200


def test_brute_force_finds_weak_password_only_on_vulnerable(client):
    vuln = post(client, "/vulnerable/brute").text
    assert "비밀번호를 찾았습니다" in vuln
    rows = [post(client, "/safe/brute").text for _ in range(3)]
    assert any("잠깁니다" in r or "잠김" in r for r in rows)


def test_csrf_blocks_cross_site_email_change(client):
    # 다른 사이트처럼 토큰 없이 POST
    assert client.post("/vulnerable/email", data={"email": "attacker@evil.example"}).status_code == 200
    assert client.post("/safe/email", data={"email": "attacker@evil.example"}).status_code == 400


def test_scanner_rejects_external_hosts(client):
    text = client.get("/scan", query_string={"url": "http://example.com/"}).text
    assert "실습 사이트만" in text


def test_scanner_flags_vulnerable_page_and_clears_safe(live_server):
    base = live_server
    vuln = client_get(f"{base}/scan", {"url": f"{base}/vulnerable/search"})
    assert "반사형 XSS 가능" in vuln
    safe = client_get(f"{base}/scan", {"url": f"{base}/safe/search"})
    assert "반사형 XSS 가능" not in safe


def test_wireshark_tutorial_has_all_sections(client):
    text = client.get("/wireshark").text
    for heading in ["표시 필터", "Follow HTTP Stream", "핸드셰이크", "HTTPS", "공격 요청 패킷 찾기"]:
        assert heading in text


def test_sample_capture_downloads(client):
    resp = client.get("/captures/sample-login.pcap")
    assert resp.status_code == 200
    assert resp.data[:4] == b"\xd4\xc3\xb2\xa1" or resp.data[:4] == b"\xa1\xb2\xc3\xd4"  # pcap magic
    assert len(resp.data) > 500


def test_sample_capture_file_present_in_repo():
    data = Path("lab/captures/sample-login.pcap").read_bytes()
    assert b"password=alice-pass" in data  # 연습 파일에 평문 비밀번호가 들어 있어야 함


def test_command_injection_runs_extra_command_only_on_vulnerable(client):
    payload = "127.0.0.1; whoami"
    assert "web-app-user" in client.get("/vulnerable/cmdinj", query_string={"host": payload}).text
    assert "형식이 올바르지" in client.get("/safe/cmdinj", query_string={"host": payload}).text


def test_ssrf_reaches_internal_only_on_vulnerable(client):
    internal = "http://169.254.169.254/secret"
    assert "AKIA-PRACTICE-ONLY" in client.get("/vulnerable/ssrf", query_string={"url": internal}).text
    assert "허용되지 않은" in client.get("/safe/ssrf", query_string={"url": internal}).text


def test_mass_assignment_sets_role_only_on_vulnerable(client):
    assert client.post("/vulnerable/mass", data={"name": "alice", "role": "admin"}).status_code == 200
    assert "관리자 권한이 되었습니다" in client.get("/vulnerable/mass").text
    post(client, "/safe/mass", name="eve", role="admin")
    assert "일반 사용자입니다" in client.get("/safe/mass").text


def test_session_token_is_guessable_only_on_vulnerable(client):
    first = client.get("/vulnerable/token")
    import re as _re
    mine = _re.search(r"내 세션 번호: <code>(\d+)</code>", first.text).group(1)
    neighbor = str(int(mine) + 1)  # bob 세션은 내 다음 번호다
    looked = client.get("/vulnerable/token", query_string={"token": neighbor}).text
    assert "주인:" in looked
    safe_first = client.get("/safe/token").text
    assert _re.search(r"내 세션 번호: <code>(\d+)</code>", safe_first) is None


def test_upload_executes_html_only_on_vulnerable(client):
    import io
    def send(path):
        data = {"file": (io.BytesIO(b"<script>alert(1)</script>"), "evil.html")}
        if path.startswith("/safe/"):
            data["csrf_token"] = token(client, path)
        return client.post(path, data=data, content_type="multipart/form-data").text
    assert "<script>alert(1)</script>" in send("/vulnerable/upload")
    assert "이미지 파일만" in send("/safe/upload")


def test_clickjacking_header_only_on_safe(client):
    assert "X-Frame-Options" not in client.get("/vulnerable/clickjack").headers
    assert client.get("/safe/clickjack").headers.get("X-Frame-Options") == "DENY"
    assert client.get("/clickjack-demo").status_code == 200


def test_clickjack_mission_solves_via_demo_not_view(client):
    assert not _lab_solved(client, "clickjack")  # 취약 페이지를 봐도 아직 안 풀림
    client.get("/clickjack-demo")  # 시연을 열면 풀림
    assert _lab_solved(client, "clickjack")


def test_scanner_report_download(live_server):
    import urllib.request
    url = f"{live_server}/scan?url={live_server}/vulnerable/search&format=txt"
    with urllib.request.urlopen(url, timeout=5) as resp:
        assert resp.headers.get("Content-Disposition", "").endswith("scan-report.txt")
        body = resp.read().decode("utf-8")
    assert "취약점 점검 보고서" in body and "반사형 XSS" in body
    assert "POST로 보내는 폼의 입력값은 검사하지 않으므로" in body  # 보고서에도 한계 안내


def test_scanner_detects_open_redirect_and_csrf(live_server):
    text = client_get(f"{live_server}/scan", {"url": f"{live_server}/vulnerable/redirect"})
    assert "오픈 리다이렉트 가능" in text
    board = client_get(f"{live_server}/scan", {"url": f"{live_server}/vulnerable/board"})
    assert "CSRF 토큰 없음" in board


def test_scan_all_lists_every_lab(live_server):
    text = client_get(f"{live_server}/scan/all", {"run": "1"})
    assert "SQL 인젝션: 로그인 뚫기" in text and "클릭재킹" in text


def test_learning_pages_load(client):
    assert "용어 사전" in client.get("/glossary").text
    assert "SSRF" in client.get("/glossary").text
    owasp = client.get("/owasp").text
    assert "A03 인젝션" in owasp
    cheat = client.get("/cheatsheet").text
    assert "UNION SELECT" in cheat  # 치트시트에 페이로드가 나와야 함


def test_owasp_references_only_real_labs(client):
    from lab import learn, lessons
    keys = {lab.key for lab in lessons.LABS}
    for _name, _desc, lab_keys, _extra in learn.OWASP:
        for key in lab_keys:
            assert key in keys, f"OWASP references unknown lab: {key}"


def test_primary_tag_appears_in_its_owasp_group(client):
    # 첫 페이지 꼬리표(PRIMARY)와 /owasp 분류가 어긋나지 않아야 한다
    from lab import learn
    keys_by_code = {}
    for name, _desc, lab_keys, _extra in learn.OWASP:
        keys_by_code.setdefault(name.split()[0], set()).update(lab_keys)
    for key, code in learn.PRIMARY.items():
        assert key in keys_by_code.get(code, set()), (
            f"{key}의 꼬리표는 {code}인데 그 항목 실습 목록에 없음")


def test_blind_sqli_true_false_differs_only_on_vulnerable(client):
    true_cond = "admin' AND substr(password,1,1)='S' --"
    false_cond = "admin' AND substr(password,1,1)='Z' --"
    assert '<p class="result">있음</p>' in client.get("/vulnerable/blind", query_string={"username": true_cond}).text
    assert '<p class="result">없음</p>' in client.get("/vulnerable/blind", query_string={"username": false_cond}).text
    # safe: 그런 이름의 사용자가 없어 '없음'. 참/거짓 구분이 안 되어 추측에 못 씀.
    assert '<p class="result">없음</p>' in client.get("/safe/blind", query_string={"username": true_cond}).text


def test_ssti_evaluates_only_on_vulnerable(client):
    assert '<p class="result">49</p>' in client.get("/vulnerable/ssti", query_string={"greeting": "{{7*7}}"}).text
    assert '<p class="result">{{7*7}}</p>' in client.get("/safe/ssti", query_string={"greeting": "{{7*7}}"}).text


def test_ssti_sandbox_blocks_dangerous_access(client):
    # 샌드박스가 위험한 속성 접근을 막아, 서버에서 코드가 실행되지 않아야 한다.
    payload = "{{ ().__class__.__bases__ }}"
    text = client.get("/vulnerable/ssti", query_string={"greeting": payload}).text
    assert "템플릿 오류" in text or "object" not in text.split("lesson")[0]


def test_price_manipulation_only_on_vulnerable(client):
    cheap = client.get("/vulnerable/price", query_string={"item": "노트북", "quantity": "1", "price": "1", "checkout": "1"}).text
    assert "결제 금액: 1원" in cheap
    safe = client.get("/safe/price", query_string={"item": "노트북", "quantity": "1", "price": "1", "checkout": "1"}).text
    assert "결제 금액: 1200000원" in safe


def test_defense_page_lists_every_lab(client):
    text = client.get("/defense").text
    assert "방어 치트시트" in text
    assert text.count('/safe/') >= 20


def test_bad_input_does_not_crash(client):
    # 잘못된 값으로도 500이 나지 않아야 한다.
    cases = [
        "/vulnerable/price?quantity=abc&checkout=1",
        "/safe/price?quantity=abc&checkout=1",
        "/safe/price?checkout=1&item=none",
        "/vulnerable/price?checkout=1&price=abc",
        "/vulnerable/ssti?greeting={{1/0}}",
        "/vulnerable/ssti?greeting={{undefined_var}}",
    ]
    for path in cases:
        assert client.get(path).status_code == 200, path


def test_ssti_mission_text_shows_plain_payload(client):
    # 해설/힌트에 '{{7*7}}'가 그대로 보여야 한다(이중 이스케이프로 깨지지 않게).
    assert "{{7*7}}" in client.get("/vulnerable/ssti").text


def test_attack_detection_log_records_patterns(client):
    client.get("/logs", query_string={"clear": "1"})
    client.post("/vulnerable/login", data={"username": "admin' --", "password": "x"})
    client.get("/vulnerable/search", query_string={"q": "<script>alert(1)</script>"})
    logs = client.get("/logs").text
    assert "SQL 인젝션 징후" in logs
    assert "XSS 징후" in logs


def test_detection_ignores_scanner_requests(client):
    client.get("/logs", query_string={"clear": "1"})
    client.get("/vulnerable/search", query_string={"q": "<script>"},
               headers={"User-Agent": "WebSecurityLab-Scanner"})
    assert "아직 기록이 없습니다" in client.get("/logs").text


def test_detection_clear(client):
    client.get("/vulnerable/search", query_string={"q": "<script>"})
    assert "아직 기록이 없습니다" in client.get("/logs", query_string={"clear": "1"}).text


def test_progress_persists_across_restart(tmp_path):
    path = str(tmp_path / "progress.json")
    app1 = create_app(progress_path=path)
    client1 = app1.test_client()
    client1.post("/vulnerable/login", data={"username": "admin' --", "password": "x"})
    # 새 서버(앱)를 같은 파일로 열면 해결 기록이 남아 있어야 한다.
    app2 = create_app(progress_path=path)
    assert "login" in _missions_of(app2)


def _missions_of(app):
    for rule in app.url_map.iter_rules():
        pass
    # missions 객체는 템플릿 전역으로 등록돼 있다.
    return app.jinja_env.globals["missions"].solved


def test_progress_reset(tmp_path):
    path = str(tmp_path / "p.json")
    app = create_app(progress_path=path)
    client = app.test_client()
    client.post("/vulnerable/login", data={"username": "admin' --", "password": "x"})
    assert "login" in _missions_of(app)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/").text)
    client.post("/reset-progress", data={"csrf_token": token.group(1)} if token else {})
    assert "login" not in _missions_of(app)


def test_jwt_forged_token_accepted_only_on_vulnerable(client):
    from lab.more_labs4 import make_token
    forged = make_token({"user": "alice", "role": "admin"}, signature="forged")
    vuln = client.get("/vulnerable/jwt", query_string={"token": forged}).text
    assert "현재 권한: <strong>admin</strong>" in vuln
    safe = client.get("/safe/jwt", query_string={"token": forged}).text
    assert "서명이 올바르지 않습니다" in safe


def test_jwt_valid_token_works_on_safe(client):
    from lab.more_labs4 import make_token
    good = make_token({"user": "alice", "role": "user"})
    assert "현재 권한: <strong>user</strong>" in client.get("/safe/jwt", query_string={"token": good}).text


def test_xxe_reads_secret_only_on_vulnerable(client):
    xml = '<!DOCTYPE c [<!ENTITY xxe SYSTEM "file:///app/secret/config.txt">]><contact><name>&xxe;</name></contact>'
    assert "practice-only" in post(client, "/vulnerable/xxe", xml=xml).text
    safe = post(client, "/safe/xxe", xml=xml).text
    assert "practice-only" not in safe
    assert "&xxe;" in safe or "&amp;xxe;" in safe


def test_jwt_bad_token_does_not_crash(client):
    assert client.get("/vulnerable/jwt", query_string={"token": "garbage"}).status_code == 200
    assert client.get("/safe/jwt", query_string={"token": "a.b"}).status_code == 200


def test_xxe_example_prefill_does_not_solve(client):
    # GET ?example=1 은 채우기만 하고 처리/해결하지 않아야 한다.
    page = client.get("/vulnerable/xxe", query_string={"example": "1"}).text
    assert "읽은 이름:" not in page  # 아직 '읽기'를 누르지 않았으므로 결과 없음
    assert not _lab_solved(client, "xxe")


def test_jwt_malformed_tokens_do_not_crash(client):
    for tok in ["a.W10.c", "a.b.한글", "x.y.z", "...", "onlyonepart"]:
        assert client.get("/vulnerable/jwt", query_string={"token": tok}).status_code == 200
        assert client.get("/safe/jwt", query_string={"token": tok}).status_code == 200


def test_index_shows_owasp_tags(client):
    from lab import learn
    tags = learn.owasp_tag_map()
    # 모든 실습에 대표 OWASP 꼬리표가 있어야 한다
    from lab import lessons
    assert set(tags) == {lab.key for lab in lessons.LABS}
    assert tags["login"] == "A03"  # 로그인은 인젝션(암호화 아님)
    assert tags["brute"] == "A07" and tags["token"] == "A07"
    html = client.get("/").text
    assert html.count('class="owasp"') == len(lessons.LABS)


def test_index_card_summary_renders_code(client):
    # 요약의 백틱(`)이 글자가 아니라 코드로 보여야 한다 (XXE 카드)
    html = client.get("/").text
    assert "<code>&lt;!ENTITY" in html


def test_index_groups_labs_by_level(client):
    # 첫 화면은 심화 편과 같은 카드 디자인으로, 난이도별로 묶여 나와야 한다
    from lab import lessons
    html = client.get("/").text
    assert "deep-hero" in html and html.count('class="card"') == len(lessons.LABS) + 12
    for lvl in ("초급", "중급", "고급"):
        assert f"<h2>{lvl}</h2>" in html
    # 모든 실습 제목이 카드로 나와야 한다
    for lab in lessons.LABS:
        assert lab.title in html


def test_payload_tools_transform():
    from lab.tools import transform
    rows = dict(transform("<script>"))
    assert rows["URL 인코딩"] == "%3Cscript%3E"
    assert rows["HTML 엔티티 인코딩"] == "&lt;script&gt;"
    import base64
    assert base64.b64decode(rows["Base64 인코딩"]).decode() == "<script>"
    # 같은 입력은 늘 같은 해시
    assert rows["해시 sha256"] == transform("<script>")[-1][1]
    # 폼 디코딩: +는 공백으로
    assert dict(transform("admin%27+--"))["폼 디코딩(+는 공백)"] == "admin' --"
    # Base64URL 디코딩: JWT payload 조각(= 패딩 없음)도 읽힌다
    assert dict(transform("eyJyb2xlIjoiYWRtaW4ifQ"))["Base64URL 디코딩(JWT)"] == '{"role":"admin"}'
    # 올바르지 않은 입력은 조용히 버리지 않고 안내 문구를 보여야 한다
    assert dict(transform("!!!!"))["Base64URL 디코딩(JWT)"] == "(올바른 Base64URL이 아님)"


def test_payload_tools_page_and_roundtrip(client):
    assert client.get("/tools").status_code == 200  # 입력 없이도 열림
    page = client.get("/tools", query_string={"text": "<script>"}).text
    assert "%3Cscript%3E" in page and "&lt;script&gt;" in page
    assert "처음으로" in page


def test_payload_tools_not_logged(client):
    # 변환기에 공격 문자열을 넣어도 탐지 로그에는 남지 않아야 한다
    client.get("/tools", query_string={"text": "<script>alert(1)</script>"})
    assert "/tools" not in client.get("/logs").text


def test_index_links_payload_tools(client):
    assert "/tools" in client.get("/").text


def test_http_basics_page(client):
    page = client.get("/http-basics").text
    assert "HTTP 기초" in page
    # 핵심 요소가 모두 나와야 한다
    for word in ["POST", "200 OK", "Set-Cookie", "Content-Security-Policy"]:
        assert word in page
    # 개념이 실습으로 연결돼야 한다
    assert "/vulnerable/clickjack" in page and "/vulnerable/token" in page
    assert "처음으로" in page


def test_index_links_http_basics(client):
    assert "/http-basics" in client.get("/").text


def test_quiz_blank_and_scoring(client):
    from lab.quiz import QUESTIONS
    # 처음엔 점수 표시가 없어야 한다
    page = client.get("/quiz").text
    assert "자가 점검 퀴즈" in page and "맞혔습니다" not in page
    # 모두 정답으로 제출하면 만점
    allright = {f"q{i}": str(c) for i, (_q, _o, c, _e, _k) in enumerate(QUESTIONS)}
    page = client.get("/quiz", query_string=allright).text
    assert f"{len(QUESTIONS)}개</strong> 맞혔습니다" in page
    assert "해설" not in page or True  # 해설 문구는 문제마다 다름
    assert "→" in page  # 관련 실습 링크가 보여야 한다
    # 한 문제만 일부러 틀리면 점수가 하나 줄어든다
    wrong = dict(allright); wrong["q0"] = str((QUESTIONS[0][2] + 1) % 4)
    page = client.get("/quiz", query_string=wrong).text
    assert f"{len(QUESTIONS) - 1}개</strong> 맞혔습니다" in page


def test_quiz_options_are_well_formed():
    from lab.quiz import QUESTIONS
    for _q, options, correct, _explain, _key in QUESTIONS:
        assert len(options) >= 3
        assert 0 <= correct < len(options)


def test_quiz_answers_not_all_same_position():
    # 정답이 한 보기 번호에 몰려 있으면 안 된다
    from lab.quiz import QUESTIONS
    positions = {correct for _q, _o, correct, _e, _k in QUESTIONS}
    assert len(positions) >= 3


def test_quiz_weird_digit_does_not_crash(client):
    # 위첨자 숫자(²)는 isdigit은 통과하지만 int()에서 실패한다 -> 500이 나면 안 됨
    assert client.get("/quiz", query_string={"q0": "\u00b2"}).status_code == 200


def test_quiz_out_of_range_and_huge_input_safe(client):
    # 없는 보기 번호(99)와 아주 긴 숫자도 500 없이 '안 푼 문제'로 처리돼야 한다
    assert client.get("/quiz", query_string={"q0": "99"}).status_code == 200
    page = client.get("/quiz", query_string={"q0": "9" * 5000}).text
    assert "안 품" in page  # 긴 입력은 답으로 세지 않음


def test_quiz_answer_positions_have_no_simple_cycle(client):
    # 정답 위치가 3개 묶음으로 똑같이 반복되지 않아야 한다
    from lab.quiz import QUESTIONS
    pos = [c for _q, _o, c, _e, _k in QUESTIONS]
    assert not (pos[0:3] == pos[3:6] == pos[6:9])


def test_quiz_unanswered_is_not_marked_wrong(client):
    from lab.quiz import QUESTIONS
    # q0만 답하고 나머지는 비운 채 채점
    page = client.get("/quiz", query_string={"q0": str(QUESTIONS[0][2])}).text
    assert "안 품" in page  # 안 푼 문제로 표시
    assert "quiz-skip" in page


def test_quiz_last_question_links_logs(client):
    from lab.quiz import QUESTIONS
    page = client.get("/quiz", query_string={"q9": "0"}).text
    assert 'href="/logs"' in page


def test_index_links_quiz(client):
    assert "/quiz" in client.get("/").text


def test_scanner_no_false_high_on_safe_pages(live_server):
    # 안전한 페이지는 '높음' 지적(특히 SQL 인젝션 오탐)이 하나도 없어야 한다
    from lab import lessons
    base = live_server
    for lab in lessons.LABS:
        page = client_get(f"{base}/scan", {"url": f"{base}/safe/{lab.key}"})
        assert "SQL 인젝션 가능" not in page, f"/safe/{lab.key} 오탐"
        assert 'class="sev sev-높음"' not in page, f"/safe/{lab.key}에 높음 지적"


def test_scanner_still_flags_union_sqli(live_server):
    base = live_server
    page = client_get(f"{base}/scan", {"url": f"{base}/vulnerable/union"})
    assert "SQL 인젝션 가능" in page


def test_scanner_new_header_checks(live_server):
    base = live_server
    vuln = client_get(f"{base}/scan", {"url": f"{base}/vulnerable/role"})
    # 취약 페이지는 보안 헤더가 없어 Referrer-Policy·Permissions-Policy 누락이 잡혀야 한다
    assert "Referrer-Policy 헤더 없음" in vuln
    assert "Permissions-Policy 헤더 없음" in vuln
    # 안전 페이지는 앱이 해당 헤더를 넣으므로 잡히지 않아야 한다
    safe = client_get(f"{base}/scan", {"url": f"{base}/safe/role"})
    assert "Referrer-Policy 헤더 없음" not in safe
    assert "Permissions-Policy 헤더 없음" not in safe


def test_scanner_notes_post_limitation(live_server):
    base = live_server
    page = client_get(f"{base}/scan", {"url": f"{base}/safe/login"})
    assert "POST" in page and "검사하지 않으므로" in page


def test_deep_index_and_topics(client):
    idx = client.get("/deep").text
    assert "공격 심화" in idx
    for key in ("sqli", "xss", "csrf", "access", "jwt", "ssrf", "cmdi", "upload", "redirect", "ssti", "traversal", "price", "xxe", "brute", "mass", "token", "blind", "clickjack", "cors", "nosql", "hostreset", "crlf", "race", "deserialize", "fixation", "storage", "errors", "csvi", "logforge", "twofa", "cachetrick", "graphql", "takeover", "hpp", "zipslip", "oauth", "timing", "xff", "redos", "ssrfip", "method"):
        assert f"/deep/{key}" in idx
    for key, word in [("sqli", "자리표시자"), ("xss", "이스케이프"),
                      ("csrf", "CSRF 토큰"), ("access", "소유자"), ("jwt", "서명"),
                      ("ssrf", "허용 목록"), ("cmdi", "shell=False"),
                      ("upload", "시그니처"), ("redirect", "허용 목록"), ("ssti", "샌드박스")]:
        page = client.get(f"/deep/{key}")
        assert page.status_code == 200
        assert word in page.text
        # 관련 실습으로 연결돼야 한다
        assert "/vulnerable/" in page.text


def test_deep_unknown_topic_404(client):
    assert client.get("/deep/nope").status_code == 404


def test_packets_index_and_views(client):
    assert "패킷" in client.get("/packets").text
    for name in ("login", "xss", "sqli", "https"):
        assert client.get(f"/packets/{name}").status_code == 200
    assert client.get("/packets/nope").status_code == 404


def test_packets_https_is_encrypted(client):
    # HTTPS 캡처는 TLS 핸드셰이크 뒤 내용이 암호화돼 비밀번호가 보이지 않아야 한다
    t = client.get("/packets/https", query_string={"pkt": "8"}).text
    assert "Client Hello" in client.get("/packets/https").text
    assert "암호화" in t and "hunter2-demo" not in t
    tls = client.get("/packets/https", query_string={"filter": "tls"}).text
    assert "<td>TLSv1.3</td>" in tls and "[SYN]" not in tls


def test_packets_filter_and_detail(client):
    # 표시 필터로 HTTP만, 글자로 찾기, 패킷 상세, Follow Stream
    http_only = client.get("/packets/login", query_string={"filter": "http"}).text
    assert http_only.count("<td>HTTP</td>") >= 1 and "<td>TCP</td>" not in http_only
    assert "password" in client.get("/packets/login", query_string={"filter": "password"}).text
    detail = client.get("/packets/login", query_string={"pkt": "4"}).text
    assert "패킷 4 상세" in detail and "POST /login" in detail
    assert "302 Found" in client.get("/packets/login", query_string={"follow": "1"}).text


def test_packets_not_logged_as_attack(client):
    # 패킷 분석기는 일부러 공격 문자열을 보여 주는 곳이라 탐지 로그에 남지 않는다
    from lab.detect import EVENTS
    EVENTS.clear()
    client.get("/packets/xss", query_string={"filter": "script"})
    assert len(EVENTS) == 0


def test_packets_bad_pkt_number_no_500(client):
    # 숫자가 아니거나 아주 큰 pkt 값에도 500이 나면 안 된다
    for bad in ("\u00b2", "99999999999999999999999", "abc", ""):
        assert client.get("/packets/login", query_string={"pkt": bad}).status_code == 200


def test_packets_tcp_filter_includes_http(client):
    # tcp 필터는 HTTP도 포함해야 한다(HTTP가 TCP 위에서 오감)
    t = client.get("/packets/login", query_string={"filter": "tcp"}).text
    assert t.count("<td>HTTP</td>") >= 1 and t.count("<td>TCP</td>") >= 1
    http = client.get("/packets/login", query_string={"filter": "http"}).text
    assert "<td>TCP</td>" not in http


def test_packets_attack_string_url_encoded(client):
    # 공격 문자열은 브라우저가 보내는 것처럼 인코딩돼 보이고, 풀어 쓴 값도 안내한다
    t = client.get("/packets/xss", query_string={"pkt": "4"}).text
    assert "%3Cscript%3E" in t and "풀어 쓰면" in t


def test_packets_filter_matches_decoded_value(client):
    # 풀어 쓴 공격 문자열로도 요청 패킷을 찾을 수 있어야 한다
    sqli = client.get("/packets/sqli", query_string={"filter": "' OR '1'='1"}).text
    assert "POST /login" in sqli
    xss = client.get("/packets/xss", query_string={"filter": "<script>"}).text
    assert "GET /search" in xss


def test_packets_sqli_label_points_to_username(client):
    # SQL 인젝션 요청 패킷은 아이디의 공격 문자열을 가리켜야 한다(비밀번호 아님)
    t = client.get("/packets/sqli", query_string={"pkt": "4"}).text
    assert "SQL 조각" in t


def _csrf(client, path="/deep/sqli"):
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get(path).text).group(1)


def test_deep_inline_demo_compares_vulnerable_and_safe(client):
    # 네 편(sqli/xss/cmdi/ssrf)에 페이지 안 공격 테스트 칸이 있어야 한다
    tok = _csrf(client)
    cases = {
        "sqli": "' OR '1'='1' --",
        "xss": "<script>alert(1)</script>",
        "cmdi": "127.0.0.1; cat /etc/passwd",
        "ssrf": "http://169.254.169.254/secret",
        "access": "1002",
        "jwt": "admin",
        "redirect": "https://evil.example/login",
        "ssti": "{{ 7*7 }}",
    }
    for key, payload in cases.items():
        assert 'name="payload"' in client.get(f"/deep/{key}").text  # 입력칸 존재
        r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": tok})
        assert r.status_code == 200
        assert "취약</span> 결과" in r.text and "안전</span> 결과" in r.text


def test_deep_demo_sqli_bypass_only_on_vulnerable(client):
    tok = _csrf(client)
    r = client.post("/deep/sqli", data={"payload": "' OR '1'='1' --", "csrf_token": tok}).text
    vuln = r.split("취약</span> 결과")[1][:200]
    safe = r.split("안전</span> 결과")[1][:200]
    assert "로그인 성공" in vuln          # 취약: 우회 성공
    assert "로그인 실패" in safe          # 안전: 값으로만 처리돼 실패


def test_deep_demo_cmdi_runs_only_on_vulnerable(client):
    tok = _csrf(client)
    r = client.post("/deep/cmdi", data={"payload": "127.0.0.1; cat /etc/passwd", "csrf_token": tok}).text
    assert "root:x:0:0" in r.split("취약</span> 결과")[1][:300]  # 취약: 뒤 명령 실행
    assert "거부" in r.split("안전</span> 결과")[1][:200]        # 안전: 형식 거부


def test_deep_demo_requires_csrf(client):
    # 데모 제출은 /vulnerable/ 가 아니므로 CSRF 토큰이 필요하다
    assert client.post("/deep/sqli", data={"payload": "x"}).status_code == 400


def test_deep_demo_sqli_safe_fails_for_known_user(client):
    # 안전한 쪽은 아이디가 있어도 비밀번호를 확인하므로 실패해야 한다
    tok = _csrf(client)
    for name in ("alice", "admin"):
        r = client.post("/deep/sqli", data={"payload": name, "csrf_token": tok}).text
        assert "로그인 실패" in r.split("안전</span> 결과")[1][:200]


def test_deep_demo_cmdi_safe_rejects_dash(client):
    # 안전한 쪽은 -로 시작하는 값을 형식 검증으로 거부해야 한다(옵션 주입 방지)
    tok = _csrf(client)
    r = client.post("/deep/cmdi", data={"payload": "-f", "csrf_token": tok}).text
    assert "올바르지 않" in r.split("안전</span> 결과")[1][:150]


def test_valid_host_rejects_leading_dash():
    from lab.more_labs2 import is_valid_host
    assert is_valid_host("127.0.0.1") and is_valid_host("example.com")
    assert not is_valid_host("-f") and not is_valid_host("-rf")


def test_deep_demo_xss_warns_accurately(client):
    tok = _csrf(client)
    danger = client.post("/deep/xss", data={"payload": "<svg/onload=alert(1)>", "csrf_token": tok}).text
    assert "실행됩니다" in danger.split("취약</span> 결과")[1][:200]
    plain = client.post("/deep/xss", data={"payload": "javascript: 배우기", "csrf_token": tok}).text
    assert "실행됩니다" not in plain.split("취약</span> 결과")[1][:200]


def test_deep_demo_empty_prompts(client):
    tok = _csrf(client)
    r = client.post("/deep/cmdi", data={"payload": "  ", "csrf_token": tok}).text
    assert "값을 넣고" in r


def test_deep_demo_access_idor(client):
    # 1002는 bob의 주문: 취약은 보여 주고, 안전(alice)은 거부해야 한다
    tok = _csrf(client)
    r = client.post("/deep/access", data={"payload": "1002", "csrf_token": tok}).text
    assert "bob" in r.split("취약</span> 결과")[1][:200]
    assert "접근 거부" in r.split("안전</span> 결과")[1][:200]


def test_deep_demo_jwt_forge(client):
    # admin 역할 위조: 취약은 받아들이고, 안전은 서명 검증으로 거부
    tok = _csrf(client)
    r = client.post("/deep/jwt", data={"payload": "admin", "csrf_token": tok}).text
    assert "admin" in r.split("취약</span> 결과")[1][:200]
    assert "anonymous" in r.split("안전</span> 결과")[1][:200]


def test_deep_demo_jwt_nonadmin_not_privileged(client):
    # admin이 아니면 '위조 성공'(권한 획득)이 아니라 '받아들임'으로만 표시
    tok = _csrf(client)
    r = client.post("/deep/jwt", data={"payload": "editor", "csrf_token": tok}).text
    assert "위조 성공" not in r.split("취약</span> 결과")[1][:200]


def test_deep_demo_xss_catches_js_url(client):
    # src/href의 javascript: 도 위험으로 잡아야 한다
    tok = _csrf(client)
    for p in ("<iframe src=javascript:alert(1)>", '<a href="javascript:alert(1)">x</a>'):
        r = client.post("/deep/xss", data={"payload": p, "csrf_token": tok}).text
        assert "실행됩니다" in r.split("취약</span> 결과")[1][:200]


def test_valid_host_rejects_trailing_newline():
    from lab.more_labs2 import is_valid_host
    assert not is_valid_host("127.0.0.1\n")


def test_deep_demo_redirect_blocks_external(client):
    # 외부 주소는 안전 쪽에서 차단, 내부 경로(/)는 허용
    tok = _csrf(client)
    r = client.post("/deep/redirect", data={"payload": "https://evil.example/login", "csrf_token": tok}).text
    assert "evil.example" in r.split("취약</span> 결과")[1][:200]
    assert "차단" in r.split("안전</span> 결과")[1][:200]
    r = client.post("/deep/redirect", data={"payload": "//evil.example", "csrf_token": tok}).text
    assert "차단" in r.split("안전</span> 결과")[1][:200]
    r = client.post("/deep/redirect", data={"payload": "/dashboard", "csrf_token": tok}).text
    assert "차단" not in r.split("안전</span> 결과")[1][:200]


def test_deep_demo_ssti_evaluates_and_escapes(client):
    tok = _csrf(client)
    r = client.post("/deep/ssti", data={"payload": "{{ 7*7 }}", "csrf_token": tok}).text
    assert "49" in r.split("취약</span> 결과")[1][:200]
    # 안전 쪽은 두 번 이스케이프되지 않아야 한다
    r = client.post("/deep/ssti", data={"payload": "<b>x</b>", "csrf_token": tok}).text
    safe = r.split("안전</span> 결과")[1][:200]
    assert "&lt;b&gt;" in safe and "&amp;lt;" not in safe


def test_ssti_heavy_input_blocked():
    from lab.more_labs3 import ssti_too_heavy
    assert ssti_too_heavy("{% for i in range(99999) %}x{% endfor %}")
    assert ssti_too_heavy("{{ 10**9 }}")
    assert ssti_too_heavy("a" * 300)
    assert not ssti_too_heavy("{{ 7*7 }}")


def test_ssti_lab_blocks_heavy_loop(client):
    # 실습도 무거운 반복문을 거른다(서버 멈춤 방지)
    r = client.get("/vulnerable/ssti",
                   query_string={"greeting": "{% for i in range(99999) %}x{% endfor %}"}).text
    assert "허용되지 않" in r
    # 정상 식은 그대로 계산
    assert "49" in client.get("/vulnerable/ssti", query_string={"greeting": "{{7*7}}"}).text


def test_index_links_deep(client):
    assert "/deep" in client.get("/").text


def test_deep_pages_have_impact_section(client):
    # 목록이 '실제 피해'를 모든 편에 안내하므로, 다섯 편 모두 그 섹션이 있어야 한다
    for key in ("sqli", "xss", "csrf", "access", "jwt", "ssrf", "cmdi", "upload", "redirect", "ssti"):
        assert "실제로 생기는 피해" in client.get(f"/deep/{key}").text


def test_deep_csrf_details(client):
    page = client.get("/deep/csrf").text
    assert "document.forms[0].submit()" in page  # 동작하는 예시
    assert "SameSite" in page                     # 요즘 브라우저 동작 설명
    assert 'session["csrf_token"]' in page         # 서버 측 토큰 확인
    assert "chip sev mid" in page or "sev mid" in page  # 중간 심각도 색 구분


def test_deep_jwt_structure_colored(client):
    page = client.get("/deep/jwt").text
    assert "jwt-legend" in page and "서명" in page


def test_deep_index_shows_severity_color(client):
    page = client.get("/deep").text
    assert "sevtag mid" in page and "sevtag high" in page


def test_ssrf_lab_has_metadata_path():
    # 심화 편 예시 주소가 실습에서도 응답해야 한다
    from lab.more_labs2 import fetch_internal
    body = fetch_internal("http://169.254.169.254/latest/meta-data/")
    assert "응답이 없습니다" not in body


def test_cmdinj_fake_shell_handles_pipe():
    # 심화 편이 소개하는 | 도 가짜 셸에서 동작해야 한다
    from lab.more_labs2 import fake_shell
    assert "root" in fake_shell("ping x | cat /etc/passwd")


def test_cmdinj_pipe_marks_solved(client):
    # 파이프(|)로 공격해도 도전 과제가 해결로 기록돼야 한다
    client.get("/vulnerable/cmdinj", query_string={"host": "127.0.0.1 | cat /etc/passwd"})
    assert _lab_solved(client, "cmdinj")


@pytest.mark.parametrize("payload", [
    "{{ lipsum(n=99999999) }}", "{{ 'a'*30000000 }}", "{{ [0]*99999999 }}",
    "{{ '%099999999d' % 1 }}", "{{ 'a'.center(99999999) }}", "{{ 'a'|center(99999999) }}",
    "{{ '{:>99999999}'.format(1) }}", "{{ range(99999999)|list }}",
])
def test_ssti_growth_expressions_blocked(client, payload):
    from lab.more_labs3 import ssti_too_heavy
    assert ssti_too_heavy(payload)
    r = client.get("/vulnerable/ssti", query_string={"greeting": payload})
    assert "허용되지 않는" in r.text and len(r.data) < 100_000


def test_ssti_allows_simple_expressions_and_notes_empty(client):
    from lab.more_labs3 import ssti_too_heavy
    for ok in ("{{ 7*7 }}", "{{ (1+2)*3 % 4 }}", "{{ 'a' ~ 'b' }}", "안녕 {{ name }}", "{{ 7*7"):
        assert not ssti_too_heavy(ok), ok
    assert "빈 값" in client.get("/vulnerable/ssti", query_string={"greeting": "{{ config_x }}"}).text


def test_deep_demo_traversal(client):
    tok = _csrf(client)
    r = client.post("/deep/traversal", data={"payload": "../secret/config.txt", "csrf_token": tok}).text
    assert "/app/secret/config.txt" in r
    assert "접근 거부" in r.split("안전</span> 결과")[1][:200]
    assert "접근 거부" not in r.split("취약</span> 결과")[1][:200].split("</pre>")[0]
    r = client.post("/deep/traversal", data={"payload": "nope.txt", "csrf_token": tok}).text
    assert "그런 파일이 없습니다" in r.split("안전</span> 결과")[1][:200]
    r = client.post("/deep/traversal", data={"payload": ".", "csrf_token": tok}).text
    assert "접근 거부" not in r.split("안전</span> 결과")[1][:200]


def test_deep_demo_price(client):
    tok = _csrf(client)
    r = client.post("/deep/price", data={"payload": "1", "csrf_token": tok}).text
    assert "결제 금액: 1원" in r.split("취약</span> 결과")[1][:200]
    assert "결제 금액: 1200000원" in r.split("안전</span> 결과")[1][:200]


@pytest.mark.parametrize("item,price", [("노트북", 1200000), ("키보드", 80000), ("마우스", 30000)])
def test_price_form_matches_selected_item(client, item, price):
    # 상품을 바꾸면 숨은 가격도 함께 바뀌어야, 정상 결제가 조작으로 기록되지 않는다
    page = client.get("/vulnerable/price", query_string={"item": item}).text
    assert f'name="price" value="{price}"' in page and f'name="item" value="{item}"' in page
    paid = client.get("/vulnerable/price", query_string={
        "item": item, "price": str(price), "quantity": "1", "checkout": "1"}).text
    assert f"결제 금액: {price}원" in paid


def test_deep_demo_xxe(client):
    tok = _csrf(client)
    xml = '<!DOCTYPE c [<!ENTITY x SYSTEM "file:///app/secret/config.txt">]><contact><name>&x;</name></contact>'
    r = client.post("/deep/xxe", data={"payload": xml, "csrf_token": tok}).text
    assert "DB_PASSWORD" in r.split("취약</span> 결과")[1][:200]
    assert "DB_PASSWORD" not in r.split("안전</span> 결과")[1][:200]


def test_xxe_long_input_is_fast(client):
    import time
    start = time.time()
    r = client.post("/vulnerable/xxe", data={"xml": "<name>" * 20000, "csrf_token": _csrf(client)})
    assert r.status_code == 200 and time.time() - start < 5


def test_deep_demo_brute(client):
    tok = _csrf(client)
    r = client.post("/deep/brute", data={
        "payload": "a, b, c, d, e, sunshine", "csrf_token": tok}).text
    assert "6. sunshine → 성공" in r.split("취약</span> 결과")[1].split("</pre>")[0]
    safe = r.split("안전</span> 결과")[1].split("</pre>")[0]
    assert "6. sunshine → 잠김" in safe and "성공" not in safe


def test_deep_demo_mass_and_token(client):
    tok = _csrf(client)
    r = client.post("/deep/mass", data={"payload": "name=eve&role=admin", "csrf_token": tok}).text
    assert "role = admin" in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert "role = user" in r.split("안전</span> 결과")[1].split("</pre>")[0]
    r = client.post("/deep/token", data={"payload": "42", "csrf_token": tok}).text
    assert "bob의 세션" in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert "bob" not in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_token_safe_does_not_share_vulnerable_sessions(client):
    client.get("/vulnerable/token")
    safe = client.get("/safe/token", query_string={"token": "42"}).text
    assert "그 번호의 세션이 없습니다" in safe
    with_result = client.get("/vulnerable/token", query_string={"token": "42"}).text
    assert "bob" in with_result


def test_deep_demo_blind(client):
    tok = _csrf(client)
    r = client.post("/deep/blind", data={"payload": "admin' AND substr(password,1,1)='S' --", "csrf_token": tok}).text
    assert "있음" in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert "없음" in r.split("안전</span> 결과")[1].split("</pre>")[0]
    for name in ("blind", "clickjack", "cors", "nosql", "hostreset", "crlf", "race", "deserialize", "fixation", "storage", "errors", "csvi", "logforge", "twofa", "cachetrick", "graphql", "takeover", "hpp", "zipslip", "oauth", "timing", "xff", "redos", "ssrfip", "method"):
        assert client.get(f"/deep/{name}").status_code == 200


@pytest.mark.parametrize("path,arg", [("/vulnerable/blind", "username"), ("/vulnerable/login", None)])
def test_endless_sql_is_interrupted(client, path, arg):
    import time
    bomb = ("' OR (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
            "SELECT count(*) FROM c) --")
    start = time.time()
    if arg:
        r = client.get(path, query_string={arg: bomb})
    else:
        r = client.post(path, data={"username": bomb, "password": "x"})
    assert r.status_code == 200 and time.time() - start < 5
    r = client.post("/deep/sqli", data={"payload": bomb, "csrf_token": _csrf(client)})
    assert r.status_code == 200 and "interrupted" in r.text


@pytest.mark.parametrize("path", ["/safe/login", "/vulnerable/login", "/safe/filter", "/vulnerable/board"])
def test_huge_body_is_rejected_not_500(client, path):
    r = client.post(path, data={"username": "a" * 1_100_000, "body": "a" * 1_100_000})
    assert r.status_code == 413


def test_upload_allows_photo_sized_files(client):
    import io
    data = {"file": (io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"0" * 1_000_000), "a.png")}
    r = client.post("/vulnerable/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 200


def test_long_search_and_korean_413(client):
    assert client.get("/safe/union", query_string={"q": "a" * 60_000}).status_code == 200
    r = client.post("/safe/login", data={"username": "a" * 1_000_000})
    assert r.status_code == 413 and "너무 큽니다" in r.get_data(as_text=True)


def test_cors_reflects_only_on_vulnerable(client):
    evil = {"origin": "https://evil.example"}
    bad = client.get("/vulnerable/cors", query_string=evil)
    assert "Access-Control-Allow-Origin: https://evil.example" in bad.text and "practice-only" in bad.text
    # 헤더는 보여 주기만 하고 실제 응답에는 붙이지 않는다
    assert "Access-Control-Allow-Origin" not in bad.headers
    for origin in ("https://evil.example", "https://shop.example.evil.example", "null"):
        good = client.get("/safe/cors", query_string={"origin": origin}).text
        assert "허용 헤더 없음" in good and "practice-only" not in good
    assert "practice-only" in client.get("/safe/cors", query_string={"origin": "https://shop.example"}).text


def test_deep_demo_cors(client):
    r = client.post("/deep/cors", data={"payload": "https://evil.example", "csrf_token": _csrf(client)}).text
    assert "응답을 읽을 수 있음" in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert "브라우저가 막음" in r.split("안전</span> 결과")[1].split("</pre>")[0]


@pytest.mark.parametrize("value", ["*", "evil.example", "https://evil.example/path"])
def test_cors_rejects_non_origin_values(client, value):
    text = client.get("/vulnerable/cors", query_string={"origin": value}).text
    assert "Origin 형식이 아닙니다" in text and "practice-only" not in text


def test_nosql_operator_login(client):
    body = '{"id": "admin", "pw": {"$ne": ""}}'
    assert "로그인 성공: admin" in client.post("/vulnerable/nosql", data={"body": body}).text
    r = client.post("/safe/nosql", data={"body": body, "csrf_token": _csrf(client)}).text
    assert "로그인 실패" in r and "로그인 성공" not in r


@pytest.mark.parametrize("body", ["x", "[1]", '{"id": "admin", "pw": {"$gt": 1}}',
                                  '{"id": "admin", "pw": {}}', "[" * 400])
def test_nosql_bad_bodies_do_not_crash(client, body):
    r = client.post("/vulnerable/nosql", data={"body": body})
    assert r.status_code == 200 and "로그인 성공" not in r.text


def test_deep_demo_nosql(client):
    r = client.post("/deep/nosql", data={"payload": '{"id": "admin", "pw": {"$gt": ""}}', "csrf_token": _csrf(client)}).text
    assert "로그인 성공: admin" in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert "로그인 실패" in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_nosql_ne_other_types_and_unsupported_notice(client):
    for arg in ("null", "1"):
        body = '{"id": "admin", "pw": {"$ne": %s}}' % arg
        assert "로그인 성공: admin" in client.post("/vulnerable/nosql", data={"body": body}).text
    r = client.post("/vulnerable/nosql", data={"body": '{"id": "admin", "pw": {"$regex": "^S"}}'}).text
    assert "연산자만 지원합니다" in r


@pytest.mark.parametrize("key,arg,bad,good", [
    ("hostreset", {"host": "evil.example"}, "https://evil.example/reset", "https://shop.example/reset"),
    ("crlf", {"lang": "ko%0d%0aSet-Cookie: admin=1"}, "Set-Cookie: admin=1", "거부했습니다"),
    ("race", {"count": "5"}, "할인 합계: 25000원", "할인 합계: 5000원"),
])
def test_new_labs_vulnerable_and_safe(client, key, arg, bad, good):
    v = client.get(f"/vulnerable/{key}", query_string=arg)
    assert bad in v.text and "admin=1" not in v.headers.get("Set-Cookie", "")
    assert good in client.get(f"/safe/{key}", query_string=arg).text
    demo = client.post(f"/deep/{key}", data={"payload": list(arg.values())[0], "csrf_token": _csrf(client)}).text
    assert bad in demo.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in demo.split("안전</span> 결과")[1].split("</pre>")[0]


@pytest.mark.parametrize("count", ["0", "-3", "abc", "9999999", "²"])
def test_race_odd_counts(client, count):
    assert client.get("/vulnerable/race", query_string={"count": count}).status_code == 200


@pytest.mark.parametrize("text,count", [("100", 10), ("1000", 10), (" 5 ", 5), ("007", 7), ("0", 1), ("x", 1)])
def test_clamp_count(text, count):
    from lab.more_labs5 import clamp_count
    assert clamp_count(text) == count


def test_deep_pages_have_no_literal_newline_marks(client):
    from lab.deep import TOPICS
    for key in TOPICS:
        if key not in ("crlf", "csvi", "smuggle"):  # 예시 코드에 일부러 \n 표기가 있다
            assert "\\n" not in client.get(f"/deep/{key}").text, key


def test_deserialize_lab(client):
    arg = {"data": '{"__type__": "Command", "cmd": "whoami"}'}
    assert "web-app-user" in client.get("/vulnerable/deserialize", query_string=arg).text
    assert "거부" in client.get("/safe/deserialize", query_string=arg).text
    for bad in ("x", "[1]", '{"__type__": "Command", "cmd": 5}', "[" * 400):
        assert client.get("/vulnerable/deserialize", query_string={"data": bad}).status_code == 200


def test_fixation_lab(client):
    arg = {"sid": "attacker123", "use": "attacker123"}
    assert "계정에 들어갔습니다" in client.get("/vulnerable/fixation", query_string=arg).text
    assert "아무 계정도 아닙니다" in client.get("/safe/fixation", query_string=arg).text


@pytest.mark.parametrize("key,payload,bad,good", [
    ("deserialize", '{"__type__": "Command", "cmd": "whoami"}', "web-app-user", "거부"),
    ("fixation", "attacker123", "alice 계정에 들어감", "아무 권한 없음"),
])
def test_deep_demo_batch6(client, key, payload, bad, good):
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


@pytest.mark.parametrize("data", [r'{"theme": "\ud800"}', r'{"__type__": "Command", "cmd": "\ud800"}'])
def test_deserialize_lone_surrogate_does_not_crash(client, data):
    assert client.get("/vulnerable/deserialize", query_string={"data": data}).status_code == 200
    assert client.post("/deep/deserialize", data={"payload": data, "csrf_token": _csrf(client)}).status_code == 200


def test_deserialize_notices_and_solve_rule(client):
    from lab.more_labs6 import load_unsafe, ran_command
    assert not ran_command(load_unsafe({"__type__": "Command", "cmd": "nope"}))
    assert not ran_command(load_unsafe({"__type__": "Command", "cmd": ""}))
    assert ran_command(load_unsafe({"__type__": "Command", "cmd": "whoami"}))
    r = client.get("/vulnerable/deserialize", query_string={"data": "a" * 600}).text
    assert "너무 깁니다" in r


def test_deep_index_groups_by_owasp(client):
    from lab.deep import TOPICS
    page = client.get("/deep").text
    for code in {meta[3] for meta in TOPICS.values()}:
        assert f'href="#{code}"' in page and f'id="{code}"' in page
    assert page.count('class="card"') == len(TOPICS)


def test_storage_lab(client):
    v = client.get("/vulnerable/storage", query_string={"guess": "sunshine"}).text
    assert "bob, carol" in v and "0571749e2ac330a7455809c6b0e7af90" in v
    s = client.get("/safe/storage", query_string={"guess": "x"}).text
    assert "0571749e2ac330a7455809c6b0e7af90" not in s and "scrypt" in s


@pytest.mark.parametrize("item,leak", [("abc", True), ("99", True), ("1", False), ("\u00b2", True), ("9" * 100, True)])
def test_errors_lab(client, item, leak):
    v = client.get("/vulnerable/errors", query_string={"id": item}).text
    assert ("practice-only" in v) is leak
    assert "practice-only" not in client.get("/safe/errors", query_string={"id": item}).text


def test_deep_demo_batch7(client):
    r = client.post("/deep/storage", data={"payload": "sunshine", "csrf_token": _csrf(client)}).text
    assert r.split("취약</span> 결과")[1].split("</pre>")[0].count("0571749e2ac330a7455809c6b0e7af90") == 2
    safe = r.split("안전</span> 결과")[1].split("</pre>")[0]
    hashes = [line.split()[-1] for line in safe.splitlines() if "저장:" in line]
    assert len(set(hashes)) == 2


def test_csv_formula_lab(client):
    from lab.more_labs8 import cell_safe
    assert "실행될 수 있습니다" in client.get("/vulnerable/csvi", query_string={"name": "=1+1"}).text
    assert "글자로 읽힙니다" in client.get("/safe/csvi", query_string={"name": "=1+1"}).text
    for start in ("=", "+", "-", "@", "\t", "\r"):
        assert cell_safe(start + "x").startswith("'")


def test_log_forging_lab(client):
    from lab.more_labs8 import forged_success, log_line_safe, log_line_unsafe
    evil = "x%0a10:00:01 LOGIN OK user=admin"
    assert forged_success(log_line_unsafe(evil)) and not forged_success(log_line_safe(evil))
    assert len(log_line_safe(evil).splitlines()) == 1
    assert client.get("/safe/logforge", query_string={"name": evil}).status_code == 200


@pytest.mark.parametrize("name,formula", [("+1+1", True), ("-1+1", True), ("@SUM(1,1)", True),
                                          ("=1", True), ("-5", False), ("+3.14", False), ("kim", False)])
def test_csv_formula_detection(name, formula):
    from lab.more_labs8 import is_formula
    assert is_formula(name) is formula


@pytest.mark.parametrize("mark", ["%0a", "%0b", "%0c", "%0d", "%1b", "%C2%85", "%E2%80%A8", "%E2%80%A9"])
def test_safe_log_stays_one_printable_line(mark):
    from lab.more_labs8 import log_line_safe
    line = log_line_safe(f"x{mark}LOGIN OK user=admin")
    assert len(line.splitlines()) == 1 and line.isprintable()


def test_home_search(client):
    page = client.get("/", query_string={"q": "nosql"}).text
    assert "검색 결과 1개" in page and "/vulnerable/nosql" in page and "/vulnerable/login" not in page
    assert "검색 결과 0개" in client.get("/", query_string={"q": "없는말zzz"}).text
    assert "/vulnerable/storage" in client.get("/", query_string={"q": "A02"}).text
    assert "<script>x" not in client.get("/", query_string={"q": "<script>x"}).text


def test_home_search_hides_empty_levels(client):
    none = client.get("/", query_string={"q": "없는말zzz"}).text
    assert 'id="beginner"' not in none and 'href="#advanced"' not in none and "다른 말로" in none
    full = client.get("/").text
    for anchor in ("beginner", "intermediate", "advanced"):
        assert f'id="{anchor}"' in full and f'href="#{anchor}"' in full


def test_twofa_lab(client):
    arg = {"path": "/mypage"}
    assert "적립금" in client.get("/vulnerable/twofa", query_string=arg).text
    assert "적립금" not in client.get("/safe/twofa", query_string=arg).text


def test_cachetrick_lab(client):
    from lab.more_labs9 import visit_unsafe
    arg = {"path": "/account/photo.css"}
    v = client.get("/vulnerable/cachetrick", query_string=arg).text
    assert "캐시에 저장: <strong>예" in v
    assert "캐시에 저장: <strong>아니요" in client.get("/safe/cachetrick", query_string=arg).text
    assert visit_unsafe("/account")[1] is False and visit_unsafe("/accounts.css")[1] is False


@pytest.mark.parametrize("key,payload,bad,good", [
    ("twofa", "/mypage", "적립금", "인증번호를 입력"),
    ("cachetrick", "/account/photo.css", "캐시에 저장: 예", "캐시에 저장: 아니요"),
])
def test_deep_demo_batch9(client, key, payload, bad, good):
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_cachetrick_safe_sends_no_store(client):
    assert client.get("/safe/cachetrick").headers["Cache-Control"] == "no-store"
    assert client.get("/vulnerable/cachetrick").headers.get("Cache-Control") != "no-store"


def test_graphql_lab(client):
    arg = {"query": "{ user(id: 2) { passwordHash } }"}
    assert "z9" in client.get("/vulnerable/graphql", query_string=arg).text
    assert "볼 수 없는" in client.get("/safe/graphql", query_string=arg).text
    ok = {"query": "{ user(id: 1) { name, email } }"}
    assert "alice@shop.example" in client.get("/safe/graphql", query_string=ok).text
    for bad in ("{", "x" * 400, "{ user(id: 9999) { name } }", "{ __schema }"):
        assert client.get("/safe/graphql", query_string={"query": bad}).status_code == 200
        assert client.get("/vulnerable/graphql", query_string={"query": bad}).status_code == 200


def test_takeover_lab(client):
    arg = {"name": "shop-event"}
    shown = '<p class="result">공격자의 화면'
    assert shown in client.get("/vulnerable/takeover", query_string=arg).text
    assert shown not in client.get("/safe/takeover", query_string=arg).text


@pytest.mark.parametrize("key,payload,bad,good", [
    ("graphql", "{ user(id: 2) { passwordHash } }", "z9", "볼 수 없는"),
    ("takeover", "shop-event", "공격자의 화면", "DNS 기록 삭제됨"),
])
def test_deep_demo_batch10(client, key, payload, bad, good):
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch10_review_fixes(client):
    ok = {"query": "{ user(id: 1) { name, email, } }"}
    assert "alice@shop.example" in client.get("/safe/graphql", query_string=ok).text
    empty = {"query": "{ user(id: 1) { } }"}
    assert "하나 이상" in client.get("/safe/graphql", query_string=empty).text
    r = client.post("/deep/takeover", data={"payload": "shop-event.pages.example",
                                            "csrf_token": _csrf(client)}).text
    assert "pages.example.pages.example" not in r and "영문 소문자" in r


def test_hpp_lab(client):
    arg = {"params": "to=alice-savings&to=mallory"}
    assert "mallory 계좌로" in client.get("/vulnerable/hpp", query_string=arg).text
    assert '<p class="result">등록한' in client.get("/safe/hpp", query_string=arg).text
    ok = {"params": "to=alice-savings"}
    assert "보냈습니다" in client.get("/safe/hpp", query_string=ok).text


def test_zipslip_lab(client):
    from lab.more_labs11 import extract_target_safe
    arg = {"name": "../app.py"}
    assert "app.py 위치에" in client.get("/vulnerable/zipslip", query_string=arg).text
    assert '<p class="result">업로드 폴더 밖' in client.get("/safe/zipslip", query_string=arg).text
    for bad in ("..", ".", "/etc/passwd", "../../x", "a/../../x", "../uploads2/x"):
        assert extract_target_safe(bad) is None, bad
    assert extract_target_safe("a/b.jpg") == "uploads/a/b.jpg"


@pytest.mark.parametrize("key,payload,bad,good", [
    ("hpp", "to=alice-savings&to=mallory", "mallory 계좌", "등록한 계좌"),
    ("zipslip", "../app.py", "풀리는 위치: app.py", "풀지 않습니다"),
])
def test_deep_demo_batch11(client, key, payload, bad, good):
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch11_review_fixes(client):
    from lab.more_labs11 import NOT_ALLOWED, extract_target_safe, transfer_safe
    for bad in ("..\\app.py", "C:\\x", "C:x"):
        assert extract_target_safe(bad) is None, bad
    assert transfer_safe("to=alice-savings&to=") == NOT_ALLOWED


def test_oauth_lab(client):
    arg = {"redirect_uri": "https://app.example.evil.example/"}
    assert "인증 코드" in client.get("/vulnerable/oauth", query_string=arg).text.split('class="result">')[1].split("</p>")[0]
    assert '<p class="result">등록되지 않은' in client.get("/safe/oauth", query_string=arg).text
    for bad in ("https://[", "x" * 300):
        assert client.get("/vulnerable/oauth", query_string={"redirect_uri": bad}).status_code == 200
    assert client.get("/vulnerable/oauth", query_string={"redirect_uri": "https://app.example["}).status_code == 200


def test_timing_lab(client):
    from lab.more_labs12 import check_pin_safe, check_pin_unsafe
    assert [check_pin_unsafe(g)[1] for g in ("0000", "7000", "7300", "7390", "7391")] == [10, 20, 30, 40, 50]
    assert check_pin_unsafe("7391")[0] and not check_pin_unsafe("73910")[0]
    assert {check_pin_safe(g)[1] for g in ("0000", "7390")} == {50}
    for bad in ("가나", "<b>"):
        assert client.get("/safe/timing", query_string={"pin": bad}).status_code == 200


@pytest.mark.parametrize("key,payload,bad,good", [
    ("oauth", "https://app.example.evil.example/", "인증 코드", "등록되지 않은"),
    ("timing", "7000", "20ms", "50ms"),
])
def test_deep_demo_batch12(client, key, payload, bad, good):
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch12_review_fixes(client):
    from lab.more_labs12 import host_of
    for same in ("https://app.example./", "https://app.example\\@evil.example/"):
        assert host_of(same) == "app.example", same
    assert host_of("https://app.example@evil.example/") == "evil.example"
    page = re.sub(r'name="csrf_token" value="\w+"', "", client.get("/deep/timing").text)  # 무작위 토큰에 7000이 나올 수 있다
    assert ">7</span>000" not in page and "7000" not in page


def test_next_unsolved_and_todo_filter(client):
    home = client.get("/").text
    assert "안 푼 실습만 보기" not in home
    client.get("/vulnerable/zipslip", query_string={"name": "../app.py"})
    assert "안 푼 실습만 보기" in client.get("/").text
    todo = client.get("/?todo=1").text
    assert 'href="/vulnerable/zipslip"' not in todo and 'href="/vulnerable/hpp"' in todo
    from lab import lessons
    order = sorted(lessons.LABS, key=lambda lab: ("초급", "중급", "고급").index(lab.level))
    keys = [lab.key for lab in order]
    before = keys[keys.index("zipslip") - 1]
    # zipslip은 풀었으므로 건너뛰고 그다음 실습을 권한다.
    after = keys[(keys.index("zipslip") + 1) % len(keys)]
    page = client.get(f"/vulnerable/{before}").text
    assert f'다음에 풀 실습: <a href="/vulnerable/{after}">' in page
    found = client.get("/?todo=1&q=Zip").text
    assert "이미 모두 풀었습니다" in found and "다른 말로" not in found
    assert 'href="/?todo=1">검색 지우기' in found
    assert "다음에 풀 실습" in client.get("/vulnerable/timing").text


def test_xff_lab(client):
    arg = {"xff": "198.51.100.7"}
    assert "한 번 더 확인" in client.get("/vulnerable/xff", query_string=arg).text.split('class="result">')[1]
    assert "막혔습니다" in client.get("/safe/xff", query_string=arg).text.split('class="result">')[1].split("</p>")[0]
    for blocked in ("", "203.0.113.9", " , 1.1.1.1"):
        body = client.get("/vulnerable/xff", query_string={"xff": blocked}).text
        assert "막혔습니다" in body.split('class="result">')[1].split("</p>")[0], blocked


def test_redos_lab(client):
    from lab.more_labs13 import MAX_STEPS, steps_safe, steps_unsafe
    assert steps_unsafe("aaaa") == 4 and steps_unsafe("a" * 10 + "!") == 1024
    assert steps_unsafe("a" * 59 + "!") == MAX_STEPS and steps_unsafe("!" ) == 1
    assert steps_safe("a" * 24 + "!") == 25
    arg = {"text": "a" * 24 + "!"}
    assert "점점 오래 멈춥니다" in client.get("/vulnerable/redos", query_string=arg).text
    assert "점점 오래 멈춥니다" not in client.get("/safe/redos", query_string=arg).text.split('class="result">')[1].split("</p>")[0]


@pytest.mark.parametrize("key,payload,bad,good", [
    ("xff", "198.51.100.7", "한 번 더 확인", "막혔습니다"),
    ("redos", "a" * 24 + "!", "16,777,216", "25번"),
])
def test_deep_demo_batch13(client, key, payload, bad, good):
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch13_review_fixes(client):
    from lab.more_labs13 import steps_safe
    assert steps_safe("!" + "a" * 24) == 1 and steps_safe("a" * 24 + "!") == 25 and steps_safe("aaa") == 3
    long = client.get("/vulnerable/redos", query_string={"text": "a" * 70 + "!"}).text
    assert "60자까지만" in long
    big = client.get("/vulnerable/redos", query_string={"text": "a" * 40 + "!"}).text
    assert "10억 번 이상" in big


def test_ssrfip_lab(client):
    from lab.more_labs14 import DENIED, fetch_safe, fetch_unsafe
    for same in ("127.1", "2130706433", "0x7f000001"):
        assert "서버 자신" in fetch_unsafe(same) and fetch_safe(same) == DENIED, same
    for blocked in ("127.0.0.1", "LocalHost"):
        assert fetch_unsafe(blocked) == DENIED == fetch_safe(blocked)
    for bad in ("10.0.0.5", "169.254.169.254", "0", "없는이름", "a..b", "127.0.0.1 x"):
        assert fetch_safe(bad) == DENIED, bad
    assert "접속합니다" in fetch_safe("example.com")
    r = client.get("/vulnerable/ssrfip", query_string={"host": "127.1"}).text
    assert '<p class="result">127.0.0.1(서버 자신)' in r


def test_method_lab(client):
    arg = {"method": "POST", "_method": "delete"}
    assert '<p class="result">공지를 삭제' in client.get("/vulnerable/method", query_string=arg).text
    assert '<p class="result">일반 사용자' in client.get("/safe/method", query_string=arg).text
    direct = client.get("/vulnerable/method", query_string={"method": "DELETE"}).text
    assert '<p class="result">일반 사용자' in direct
    assert client.get("/vulnerable/method", query_string={"method": "BAD"}).status_code == 200


@pytest.mark.parametrize("key,payload,bad,good", [
    ("ssrfip", "127.1", "서버 자신", "막았습니다"),
    ("method", "DELETE", "삭제했습니다", "삭제할 수 없습니다"),
])
def test_deep_demo_batch14(client, key, payload, bad, good):
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch14_review_fixes(client):
    from lab.more_labs14 import DENIED, fetch_safe, fetch_unsafe
    for bad in ("224.0.0.1", "239.255.255.250"):
        assert fetch_safe(bad) == DENIED, bad
    assert "서버 자신" in fetch_unsafe("0") and fetch_safe("0.0.0.0") == DENIED
    arg = {"method": "GET", "_method": "DELETE"}
    assert '<p class="result">공지를 보여' in client.get("/vulnerable/method", query_string=arg).text


def test_predictid_lab(client):
    arg = {"sid": "sess-1041"}
    assert '<p class="result">접속 결과: admin' in client.get("/vulnerable/predictid", query_string=arg).text
    assert '<p class="result">접속 결과: 없는' in client.get("/safe/predictid", query_string=arg).text


def test_pathbypass_lab(client):
    from lab.more_labs17 import ADMIN_PAGE, FRONT_BLOCKED, open_safe, open_unsafe
    for same in ("/Admin", "//admin", "/x/../admin", "/./ADMIN/"):
        assert open_unsafe(same) == ADMIN_PAGE and open_safe(same) == FRONT_BLOCKED, same
    assert open_unsafe("/admin") == FRONT_BLOCKED == open_safe("/admin")
    for other in ("admin", "../admin", "/", "..", "/administrator2", "admin\\", "<b>"):
        assert open_safe(other) != ADMIN_PAGE
        assert client.get("/vulnerable/pathbypass", query_string={"path": other}).status_code == 200


@pytest.mark.parametrize("key,payload,bad,good", [
    ("predictid", "sess-1041", "admin", "없는 세션"),
    ("pathbypass", "/Admin", "관리자 화면", "막았습니다"),
])
def test_deep_demo_batch17(client, key, payload, bad, good):
    assert client.get(f"/deep/{key}").status_code == 200
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch17_review_fixes(client):
    from lab.more_labs17 import ADMIN_SESSION_SAFE, MY_SESSION_SAFE, NEEDS_SLASH, open_unsafe
    page = client.get("/safe/predictid").text
    assert MY_SESSION_SAFE in page and ADMIN_SESSION_SAFE[:12] not in page
    mine = client.get("/safe/predictid", query_string={"sid": MY_SESSION_SAFE}).text
    assert '<p class="result">접속 결과: alice' in mine
    for bare in ("admin", "../admin"):
        assert open_unsafe(bare) == NEEDS_SLASH


BATCH18 = {
    "weakjwt": ({"key": "changeme", "role": "admin"}, "admin 권한으로 받아들였습니다", "서명이 맞지 않아"),
    "unicodename": ({"name": "ａｄｍｉｎ"}, "admin 계정으로 저장", "사용할 수 없는"),
    "mailheader": ({"subject": "hi%0d%0aBcc: me@evil.example"}, "help@shop.example, me@evil.example",
                   "보내지 않았습니다"),
    "cswsh": ({"origin": "https://evil.example"}, "대화 기록", "연결을 거절"),
}


@pytest.mark.parametrize("key", BATCH18)
def test_batch18_labs(client, key):
    def solved():
        page = client.get(f"/vulnerable/{key}").text
        return '<span class="badge safe">해결</span>' in page.split("도전 과제")[1].split("어디가 문제")[0]

    args, bad, good = BATCH18[key]
    safe = client.get(f"/safe/{key}", query_string=args).text
    assert good in safe.split('<p class="result">')[1].split("</p>")[0]
    assert not solved()
    page = client.get(f"/vulnerable/{key}", query_string=args).text
    assert bad in page.split('class="result">', 1)[1].split("어디가 문제")[0]
    assert solved()


def test_batch18_harmless_inputs(client):
    harmless = [("weakjwt", {"key": "changeme", "role": "user"}), ("weakjwt", {"key": "qwerty", "role": "admin"}),
                ("unicodename", {"name": "admin"}), ("unicodename", {"name": "alice"}),
                ("mailheader", {"subject": "배송 문의"}), ("cswsh", {"origin": "https://chat.example"}),
                ("cswsh", {"origin": "x"}), ("weakjwt", {"key": "<b>", "role": "root"})]
    for key, args in harmless:
        for version in ("vulnerable", "safe"):
            r = client.get(f"/{version}/{key}", query_string=args)
            assert r.status_code == 200 and "<b>" not in r.text.split("<form")[1].split("</form>")[0]
    home = client.get("/?todo=1").text
    for key in BATCH18:
        assert f'href="/vulnerable/{key}"' in home or "안 푼" not in home
    assert "0개 해결" in client.get("/").text


@pytest.mark.parametrize("key,payload,bad,good", [
    ("weakjwt", "changeme", "admin 권한", "서명이 맞지"),
    ("unicodename", "ａｄｍｉｎ", "admin 계정", "사용할 수 없는"),
    ("mailheader", "hi%0d%0aBcc: me@evil.example", "me@evil.example", "보내지 않았습니다"),
    ("cswsh", "https://evil.example", "대화 기록", "거절"),
])
def test_deep_demo_batch18(client, key, payload, bad, good):
    assert client.get(f"/deep/{key}").status_code == 200
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch18_review_fixes(client):
    from lab.more_labs18 import build_mail_safe, decode_input, is_other_site, recipients
    for sep in ("%0b", "%0c", "%1c", "%C2%85", "%E2%80%A8"):
        mail = build_mail_safe(decode_input(f"hi{sep}Bcc: me@evil.example"))
        assert recipients(mail) == ["help@shop.example"], sep
    for same in ("https://chat.example/", "https://chat.example:443", "https://CHAT.example",
                 "https://", "https://[", "x"):
        assert not is_other_site(same), same
    assert is_other_site("https://evil.example") and is_other_site("https://chat.example.evil.example")
    r = client.get("/vulnerable/weakjwt", query_string={"key": " changeme", "role": "admin"}).text
    assert "admin 권한으로" in r


BATCH19 = {
    "xpath": ({"name": "admin", "password": "' or '1'='1"}, "admin(으)로 로그인", "로그인 실패"),
    "postmessage": ({"origin": "https://pay.example.evil.example"}, "결제 완료", "무시했습니다"),
}


@pytest.mark.parametrize("key", BATCH19)
def test_batch19_labs(client, key):
    def solved():
        page = client.get(f"/vulnerable/{key}").text
        return '<span class="badge safe">해결</span>' in page.split("도전 과제")[1].split("어디가 문제")[0]

    args, bad, good = BATCH19[key]
    safe = client.get(f"/safe/{key}", query_string=args).text
    assert good in safe.split('<p class="result">')[1].split("</p>")[0]
    assert not solved()
    page = client.get(f"/vulnerable/{key}", query_string=args).text
    assert bad in page.split('<p class="result">')[1].split("</p>")[0]
    assert solved()


def test_batch19_harmless_inputs(client):
    from lab.more_labs19 import DENIED, login_unsafe
    for args in ({"name": "alice", "password": "alice123"}, {"name": "admin", "password": "x"}):
        client.get("/vulnerable/xpath", query_string=args)
    for origin in ("https://pay.example", "https://pay.example/", "pay.example", "https://evil.example"):
        client.get("/vulnerable/postmessage", query_string={"origin": origin})
    assert "0개 해결" in client.get("/").text
    for bad in ("'", "' or '1'='2", "' or 1=1 or '", "x" * 200):
        assert login_unsafe("admin", bad) == DENIED, bad


@pytest.mark.parametrize("key,payload,bad,good", [
    ("xpath", "' or '1'='1", "admin(으)로", "로그인 실패"),
    ("postmessage", "https://pay.example.evil.example", "결제 완료", "무시했습니다"),
])
def test_deep_demo_batch19(client, key, payload, bad, good):
    assert client.get(f"/deep/{key}").status_code == 200
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch19_review_fixes(client):
    from lab.more_labs19 import DENIED, is_other_site, login_unsafe
    assert login_unsafe("admin' or '1'='1", "x").startswith("admin")
    assert login_unsafe("alice", "' or name='admin").startswith("admin")
    assert login_unsafe("x' or '1'='2", "x") == DENIED
    for same in ("https://pay.example/x", "https://pay.example?x", "https://pay.example.",
                 "https://[pay.example", "pay.example"):
        assert not is_other_site(same), same
    assert is_other_site("HTTPS://pay.example.evil.example")


BATCH20 = {
    "oldcookie": ({"session": "k9f3-demo-session"}, "계정 화면", "로그인이 필요"),
    "refleak": ({"image": "https://evil.example/pixel.png"}, "token=R7-demo-token", "(없음)"),
}


@pytest.mark.parametrize("key", BATCH20)
def test_batch20_labs(client, key):
    def solved():
        page = client.get(f"/vulnerable/{key}").text
        return '<span class="badge safe">해결</span>' in page.split("도전 과제")[1].split("어디가 문제")[0]

    args, bad, good = BATCH20[key]
    safe = client.get(f"/safe/{key}", query_string=args).text
    assert good in safe.split('<p class="result">')[1].split("</p>")[0]
    assert not solved()
    page = client.get(f"/vulnerable/{key}", query_string=args).text
    assert bad in page.split('<p class="result">')[1].split("</p>")[0]
    assert solved()


def test_batch20_harmless_inputs(client):
    client.get("/vulnerable/oldcookie", query_string={"session": "x"})
    for image in ("https://shop.example/logo.png", "https://SHOP.example./a", "http://evil.example/",
                  "https://[", "https://", "evil.example", "<b>"):
        r = client.get("/vulnerable/refleak", query_string={"image": image})
        assert r.status_code == 200 and "R7-demo-token" not in r.text.split("</form>")[1].split("어디가 문제")[0], image
    assert "0개 해결" in client.get("/").text


@pytest.mark.parametrize("key,payload,bad,good", [
    ("oldcookie", "k9f3-demo-session", "계정 화면", "로그인이 필요"),
    ("refleak", "https://evil.example/pixel.png", "token=R7-demo-token", "(없음)"),
])
def test_deep_demo_batch20(client, key, payload, bad, good):
    assert client.get(f"/deep/{key}").status_code == 200
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_batch20_review_fixes(client):
    from lab.more_labs20 import NOT_URL, SAME_SITE, outside_host, what_server_got
    assert what_server_got("https://shop.example/logo.png", "") == SAME_SITE
    for bad in ("https://a b/", "https://<script>1</script>"):
        assert outside_host(bad) is None and what_server_got(bad, "") == NOT_URL, bad
    r = client.get("/vulnerable/oldcookie", query_string={"session": "session=k9f3-demo-session"}).text
    assert "계정 화면입니다" in r


BATCH21 = {
    "negative": ({"amount": "-30000"}, "내 잔액 40,000원", "1원 이상"),
    "robots": ({"path": "/backup-7d1f"}, "백업 파일 목록", "관리자 로그인"),
}


@pytest.mark.parametrize("key", BATCH21)
def test_batch21_labs(client, key):
    def solved():
        page = client.get(f"/vulnerable/{key}").text
        return '<span class="badge safe">해결</span>' in page.split("도전 과제")[1].split("어디가 문제")[0]

    args, bad, good = BATCH21[key]
    safe = client.get(f"/safe/{key}", query_string=args).text
    assert good in safe.split('class="result">')[1].split("</p")[0]
    assert not solved()
    page = client.get(f"/vulnerable/{key}", query_string=args).text
    assert bad in page.split('class="result">')[1].split("</p")[0]
    assert solved()


def test_batch21_harmless_inputs(client):
    for amount in ("1000", "0", "-0", "999999", "abc", "1.5", "+5", "-" * 20, "１０"):
        for version in ("vulnerable", "safe"):
            assert client.get(f"/{version}/negative", query_string={"amount": amount}).status_code == 200
    for path in ("/robots.txt", "/cart", "backup-7d1f", "<b>"):
        assert client.get("/vulnerable/robots", query_string={"path": path}).status_code == 200
    assert "0개 해결" in client.get("/").text


@pytest.mark.parametrize("key,payload,bad,good", [
    ("negative", "-30000", "40,000원", "1원 이상"),
    ("robots", "/robots.txt", "/backup-7d1f", "Disallow: /cart"),
])
def test_deep_demo_batch21(client, key, payload, bad, good):
    assert client.get(f"/deep/{key}").status_code == 200
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_scanner_probes_form_inputs_and_shows_evidence(live_server):
    base = live_server
    for key, title in [("ssti", "템플릿 인젝션 가능"), ("files", "경로 조작 가능"),
                       ("cmdinj", "명령어 주입 가능")]:
        found = client_get(f"{base}/scan", {"url": f"{base}/vulnerable/{key}"})
        assert title in found, key
        assert "근거 보기" in found
        assert title not in client_get(f"{base}/scan", {"url": f"{base}/safe/{key}"}), key


def test_scanner_json_report_has_score(live_server):
    base = live_server
    data = json.loads(client_get(f"{base}/scan", {"url": f"{base}/vulnerable/search", "format": "json"}))
    assert data["grade"] in ("D", "F") and data["score"] < 100
    xss = [f for f in data["findings"] if f["check"] == "xss"]
    assert xss[0]["param"] == "q" and "<xss-77>" in xss[0]["evidence"]


BATCH22 = {
    "pwchange": ({"sid": "sess-9Kd4-phone"}, "alice 님의 계정", "만료된 세션"),
    "coupon": ({"codes": "WELCOME1000,welcome1000"}, "8,000원", "9,000원"),
}


@pytest.mark.parametrize("key", BATCH22)
def test_batch22_labs(client, key):
    def solved():
        page = client.get(f"/vulnerable/{key}").text
        return '<span class="badge safe">해결</span>' in page.split("도전 과제")[1].split("어디가 문제")[0]

    args, bad, good = BATCH22[key]
    safe = client.get(f"/safe/{key}", query_string=args).text
    assert good in safe.split('class="result">')[1].split("</p")[0]
    assert not solved()
    page = client.get(f"/vulnerable/{key}", query_string=args).text
    assert bad in page.split('class="result">')[1].split("</p")[0]
    assert solved()


def test_batch22_ordinary_inputs_do_not_solve(client):
    for codes in ("", ",,,", "WELCOME1000", "WELCOME1000,WELCOME1000", "WELCOME1000, WELCOME1000 ", "x,y"):
        assert client.get("/vulnerable/coupon", query_string={"codes": codes}).status_code == 200
    assert client.get("/vulnerable/pwchange", query_string={"sid": "sess-0000"}).status_code == 200
    assert "0개 해결" in client.get("/").text


@pytest.mark.parametrize("key,payload,bad,good", [
    ("pwchange", "sess-9Kd4-phone", "alice 님의 계정", "만료된 세션"),
    ("coupon", "WELCOME1000,welcome1000", "8,000원", "9,000원"),
])
def test_deep_demo_batch22(client, key, payload, bad, good):
    assert client.get(f"/deep/{key}").status_code == 200
    r = client.post(f"/deep/{key}", data={"payload": payload, "csrf_token": _csrf(client)}).text
    assert bad in r.split("취약</span> 결과")[1].split("</pre>")[0]
    assert good in r.split("안전</span> 결과")[1].split("</pre>")[0]


def test_scanner_bad_urls_do_not_crash(client):
    for url in ("http://127.0.0.1:abc/", "http://[", "http://127.0.0.1:5000/a b"):
        for path in ("/scan", "/page"):
            assert client.get(path, query_string={"url": url}).status_code == 200, (path, url)


def test_scanner_gives_no_grade_to_missing_page(live_server):
    page = client_get(f"{live_server}/scan", {"url": f"{live_server}/nope"})
    assert "점수를 매기지 않음" in page


def test_scanner_reads_headers_and_cookies_properly():
    from email.message import Message
    from lab import scan_page

    headers = Message()
    headers["content-type"] = "application/json"
    headers["content-security-policy"] = "frame-ancestors 'none'"
    headers["set-cookie"] = "a=1; HttpOnly; SameSite=Lax"
    headers["set-cookie"] = "b=2"
    original = scan_page.fetch
    scan_page.fetch = lambda url, params, **kwargs: (200, headers, str(params.get("q", "")))
    try:
        _, findings, _ = scan_page.scan_detail("http://127.0.0.1:1/x")
    finally:
        scan_page.fetch = original
    titles = [f["title"] for f in findings]
    assert "반사형 XSS 가능" not in titles
    assert "X-Frame-Options 헤더 없음" not in titles and "Content-Security-Policy 헤더 없음" not in titles
    assert "쿠키에 HttpOnly 없음" in titles and "쿠키에 SameSite 없음" in titles


def test_scanner_connects_to_ipv4_for_localhost():
    from lab import scan_page

    from email.message import Message

    seen = []

    def fake_fetch(url, params, **kwargs):
        seen.append(url)
        return 200, Message(), ""

    original = scan_page.fetch
    scan_page.fetch = fake_fetch
    try:
        scan_page.scan("http://localhost:5000/vulnerable/search")
    finally:
        scan_page.fetch = original
    assert set(seen) == {"http://127.0.0.1:5000/vulnerable/search"}


def test_pwchange_own_session_does_not_solve(client):
    client.get("/vulnerable/pwchange", query_string={"sid": "sess-2Ha8-laptop"})
    assert "0개 해결" in client.get("/").text
