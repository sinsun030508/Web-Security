"""공격 심화 페이지.

실습이 '해 보는' 곳이라면, 여기는 한 공격을 처음부터 끝까지 '이해하는' 곳이다.
동작 원리, 공격 유형, 단계별 예시, 실제 피해, 방어를 디자인된 페이지로 보여 준다.
각 심화 페이지는 관련 실습으로 연결되고, 일부 편은 페이지 안에서 바로 공격을 넣어
취약한 버전과 안전한 버전의 결과를 비교해 볼 수 있다(인라인 데모).
"""

import posixpath
import re
import sqlite3
import json

from urllib.parse import parse_qsl

from flask import abort, render_template, request
from markupsafe import escape
from werkzeug.security import check_password_hash

from . import deep_more, deep_more17, deep_more18, deep_more19, deep_more20, deep_more21, deep_more22, learn
from .more_labs import CURRENT_USER, is_internal_path
from .more_labs2 import (fake_ping, fake_shell, fetch_internal, is_public_http_url,
                         is_valid_host)
from .more_labs import BOB_PASSWORD, MAX_FAILURES, PUBLIC_DIR, VIRTUAL_FILES
from .more_labs3 import PRICES, SSTI_BLOCKED_MSG, sandbox_env, ssti_too_heavy, to_int
from .more_labs5 import (clamp_count, headers_safe, headers_unsafe, redeem_safe,
                         redeem_unsafe, reset_link_safe, reset_link_unsafe)
from .more_labs6 import (load_safe, load_unsafe, parse_object, session_after_login_safe,
                         session_after_login_unsafe)
from .more_labs7 import find_item_safe, find_item_unsafe, strong_hash, weak_hash
from .more_labs8 import cell_safe, cell_unsafe, csv_text, log_line_safe, log_line_unsafe
from .more_labs9 import open_page_safe, open_page_unsafe, visit_safe, visit_unsafe
from .more_labs11 import extract_target_safe, extract_target_unsafe, transfer_safe, transfer_unsafe
from .more_labs12 import authorize_safe, authorize_unsafe, check_pin_safe, check_pin_unsafe
from .more_labs13 import MAX_TEXT, TOO_LONG, describe, attempt_safe, attempt_unsafe, steps_safe, steps_unsafe
from .more_labs14 import fetch_safe, fetch_unsafe, handle_safe, handle_unsafe
from .more_labs10 import NAME_RE, graphql_safe, graphql_unsafe, visit_event_safe, visit_event_unsafe
from .more_labs4 import NOSQL_UNSUPPORTED, has_unsupported_operator, nosql_login_safe, nosql_login_unsafe, parse_login, allowlist_cors, browser_allows_read, is_origin, reflect_cors, make_token, read_name_safely, read_payload, resolve_xxe, valid_signature

# key -> (제목, 한 줄 설명, 심각도, OWASP, 템플릿). 첫 페이지 카드와 /deep 목록에 쓰인다.
TOPICS = {
    "sqli": ("SQL 인젝션 심화", "입력값이 DB 명령으로 바뀌는 과정을 처음부터 끝까지.",
             "높음", "A03", "deep_sqli.html"),
    "xss": ("XSS 심화", "남의 브라우저에서 내 스크립트가 실행되는 원리와 막는 법.",
            "높음", "A03", "deep_xss.html"),
    "csrf": ("CSRF 심화", "로그인된 사용자가 모르는 새 요청이 보내지는 원리와 토큰 방어.",
             "중간", "A01", "deep_csrf.html"),
    "access": ("접근 제어 심화", "번호만 바꿔 남의 자료를 보는 IDOR와 권한 확인의 기본.",
               "높음", "A01", "deep_access.html"),
    "jwt": ("JWT 심화", "토큰의 구조와, 서명을 검증하지 않을 때 위조되는 원리.",
            "높음", "A02", "deep_jwt.html"),
    "ssrf": ("SSRF 심화", "서버가 공격자가 준 주소로 대신 요청하게 만드는 공격.",
             "높음", "A10", "deep_ssrf.html"),
    "cmdi": ("명령어 주입 심화", "입력값이 서버의 운영체제 명령에 섞여 실행되는 원리.",
             "높음", "A03", "deep_cmdi.html"),
    "upload": ("파일 업로드 심화", "올린 파일이 코드로 실행되거나 그대로 출력될 때 생기는 공격.",
               "높음", "A03", "deep_upload.html"),
    "redirect": ("오픈 리다이렉트 심화", "이동 주소를 사용자가 정하게 둬 가짜 사이트로 보내지는 공격.",
                 "중간", "A01", "deep_redirect.html"),
    "ssti": ("템플릿 인젝션(SSTI) 심화", "사용자 입력이 서버 템플릿 문법으로 해석돼 계산·실행되는 공격.",
             "높음", "A03", "deep_ssti.html"),
    "traversal": ("경로 조작 심화", "파일 이름에 ../ 를 섞어 공개 폴더 바깥의 파일을 읽는 공격.",
                  "높음", "A01", "deep_traversal.html"),
    "price": ("가격 조작 심화", "브라우저가 보낸 가격을 서버가 그대로 믿어 싸게 결제되는 공격.",
              "높음", "A04", "deep_price.html"),
    "xxe": ("XXE 심화", "XML의 외부 개체를 해석하게 둬 서버 파일이 읽히는 공격.",
            "높음", "A05", "deep_xxe.html"),
    "brute": ("비밀번호 대입 심화", "흔한 비밀번호를 차례로 넣어 보는 공격과 시도 제한.",
              "높음", "A07", "deep_brute.html"),
    "mass": ("권한 상승(Mass Assignment) 심화", "폼에 없는 항목을 끼워 보내 권한까지 바꾸는 공격.",
             "높음", "A01", "deep_mass.html"),
    "token": ("추측 가능한 세션 토큰 심화", "세션 번호가 순서대로라 남의 세션을 맞히는 공격.",
              "높음", "A07", "deep_token.html"),
    "blind": ("블라인드 SQL 인젝션 심화", "'있음/없음'만 보고 비밀을 한 글자씩 알아내는 공격.",
              "높음", "A03", "deep_blind.html"),
    "clickjack": ("클릭재킹 심화", "보이지 않는 창을 겹쳐 사용자가 모르게 버튼을 누르게 하는 공격.",
                  "중간", "A05", "deep_clickjack.html"),
    "cors": ("CORS 설정 실수 심화", "아무 사이트나 로그인한 사용자의 API 응답을 읽게 되는 설정 실수.",
             "높음", "A05", "deep_cors.html"),
    "nosql": ("NoSQL 인젝션 심화", "글자 대신 연산자 객체를 보내 로그인 조건을 바꾸는 공격.",
              "높음", "A03", "deep_nosql.html"),
    "hostreset": ("재설정 링크 변조 심화", "Host 값을 바꿔 비밀번호 재설정 메일의 링크를 가짜 주소로 만드는 공격.",
                  "높음", "A05", "deep_hostreset.html"),
    "crlf": ("HTTP 헤더 주입 심화", "입력의 줄바꿈이 새 응답 헤더가 되는 공격.",
             "중간", "A03", "deep_crlf.html"),
    "race": ("경쟁 상태 심화", "동시에 보낸 요청이 '한 번만' 규칙을 뚫는 문제.",
             "높음", "A04", "deep_race.html"),
    "deserialize": ("역직렬화 심화", "받은 데이터가 객체와 동작까지 정해 명령이 실행되는 공격.",
                    "높음", "A08", "deep_deserialize.html"),
    "fixation": ("세션 고정 심화", "공격자가 미리 심은 세션 ID가 로그인 세션이 되는 공격.",
                 "높음", "A07", "deep_fixation.html"),
    "storage": ("비밀번호 저장 심화", "유출돼도 비밀번호를 쉽게 알 수 없게 저장하는 방법.",
                "높음", "A02", "deep_storage.html"),
    "errors": ("오류 정보 노출 심화", "오류 화면이 파일 경로와 설정 값을 알려 주는 문제.",
               "중간", "A05", "deep_errors.html"),
    "csvi": ("CSV 수식 주입 심화", "내려받은 CSV를 여는 사람의 프로그램에서 수식이 실행되는 공격.",
             "중간", "A03", "deep_csvi.html"),
    "logforge": ("로그 위조 심화", "입력의 줄바꿈으로 가짜 기록을 끼워 넣는 공격.",
                 "중간", "A09", "deep_logforge.html"),
    "twofa": ("2단계 인증 우회 심화", "인증번호 화면을 건너뛰어 계정에 들어가는 공격.",
              "높음", "A07", "deep_twofa.html"),
    "cachetrick": ("웹 캐시 속이기 심화", "개인 화면이 캐시에 저장돼 남이 받아 가는 공격.",
                   "높음", "A05", "deep_cachetrick.html"),
    "graphql": ("GraphQL 과다 노출 심화", "질의에 적기만 하면 감춰 둔 정보까지 나오는 문제.",
                "높음", "A01", "deep_graphql.html"),
    "takeover": ("서브도메인 탈취 심화", "버려진 DNS 기록으로 회사 주소를 차지하는 공격.",
                 "높음", "A05", "deep_takeover.html"),
    "hpp": ("파라미터 중복 심화", "같은 이름을 두 번 보내 검사를 비켜 가는 공격.",
            "중간", "A04", "deep_hpp.html"),
    "zipslip": ("Zip Slip 심화", "압축 파일 속 이름으로 폴더 밖에 파일을 쓰는 공격.",
                "높음", "A01", "deep_zipslip.html"),
    "oauth": ("OAuth 리다이렉트 우회 심화", "인증 코드를 남의 서버로 보내게 만드는 공격.",
              "높음", "A07", "deep_oauth.html"),
    "timing": ("타이밍 공격 심화", "응답 시간 차이로 비밀 값을 한 글자씩 알아내는 공격.",
               "중간", "A02", "deep_timing.html"),
    "xff": ("IP 위조 심화", "요청 헤더를 바꿔 시도 제한과 접근 제한을 속이는 공격.",
            "중간", "A07", "deep_xff.html"),
    "redos": ("ReDoS 심화", "짧은 입력으로 정규식을 멈추게 만드는 공격.",
              "중간", "A04", "deep_redos.html"),
    "ssrfip": ("SSRF 차단 우회 심화", "주소 표기를 바꿔 차단 목록을 비켜 가는 공격.",
               "높음", "A10", "deep_ssrfip.html"),
    "method": ("메서드 재정의 심화", "막아 둔 메서드를 다른 길로 실행하는 공격.",
               "중간", "A01", "deep_method.html"),
}

# 인라인 데모가 있는 편과, 입력칸 안내 문구.
DEMO_META = {
    "sqli": {"label": "로그인 아이디 칸에 넣어 볼 값", "placeholder": "' OR '1'='1' --",
             "example": "' OR '1'='1' --", "lab": "login", "lab_title": "SQL 인젝션 실습"},
    "xss": {"label": "검색어로 넣어 볼 값", "placeholder": "<script>alert(1)</script>",
            "example": "<script>alert(1)</script>", "lab": "search", "lab_title": "반사형 XSS 실습"},
    "cmdi": {"label": "호스트 칸에 넣어 볼 값", "placeholder": "127.0.0.1; cat /etc/passwd",
             "example": "127.0.0.1; cat /etc/passwd", "lab": "cmdinj", "lab_title": "명령어 주입 실습"},
    "ssrf": {"label": "가져올 주소로 넣어 볼 값", "placeholder": "http://169.254.169.254/secret",
             "example": "http://169.254.169.254/secret", "lab": "ssrf", "lab_title": "SSRF 실습"},
    "access": {"label": "열어 볼 주문 번호 (나는 alice로 로그인)", "placeholder": "1002",
               "example": "1002", "lab": "order", "lab_title": "접근 제어(IDOR) 실습"},
    "jwt": {"label": "위조해 볼 역할(role)", "placeholder": "admin",
            "example": "admin", "lab": "jwt", "lab_title": "JWT 실습"},
    "redirect": {"label": "이동(next)할 주소로 넣어 볼 값", "placeholder": "https://evil.example/login",
                 "example": "https://evil.example/login", "lab": "redirect",
                 "lab_title": "오픈 리다이렉트 실습"},
    "ssti": {"label": "인사말로 넣어 볼 값(템플릿 식)", "placeholder": "{{ 7*7 }}",
             "example": "{{ 7*7 }}", "lab": "ssti", "lab_title": "템플릿 인젝션 실습"},
    "traversal": {"label": "파일 이름 칸에 넣어 볼 값", "placeholder": "../secret/config.txt",
                  "example": "../secret/config.txt", "lab": "files", "lab_title": "경로 조작 실습"},
    "price": {"label": "노트북 1대를 살 때 요청에 담아 보낼 price 값", "placeholder": "1",
              "example": "1", "lab": "price", "lab_title": "가격 조작 실습"},
    "xxe": {"label": "보낼 XML (한 줄)", "placeholder": "<contact><name>bob</name></contact>",
            "example": '<!DOCTYPE c [<!ENTITY x SYSTEM "file:///app/secret/config.txt">]><contact><name>&x;</name></contact>',
            "lab": "xxe", "lab_title": "XXE 실습"},
    "brute": {"label": "bob에게 차례로 시도할 비밀번호 (쉼표로 구분, 최대 20개)", "placeholder": "123456, password, sunshine",
              "example": "123456, password, qwerty, 111111, abc123, letmein, sunshine", "lab": "brute",
              "lab_title": "비밀번호 대입 실습"},
    "mass": {"label": "프로필 수정 요청에 담아 보낼 항목 (a=b&c=d 형식)", "placeholder": "name=alice&role=admin",
             "example": "name=alice&role=admin", "lab": "mass", "lab_title": "권한 상승 실습"},
    "token": {"label": "내 세션 번호가 41일 때 맞혀 볼 번호", "placeholder": "42",
              "example": "42", "lab": "token", "lab_title": "세션 토큰 실습"},
    "blind": {"label": "계정 확인 칸에 넣어 볼 값", "placeholder": "admin' AND substr(password,1,1)='A' --",
              "example": "admin' AND substr(password,1,1)='A' --", "lab": "blind", "lab_title": "블라인드 SQL 인젝션 실습"},
    "cors": {"label": "요청을 보낸 곳(Origin)", "placeholder": "https://evil.example",
             "example": "https://evil.example", "lab": "cors", "lab_title": "CORS 실습"},
    "nosql": {"label": "로그인 요청 본문(JSON)", "placeholder": '{"id": "admin", "pw": {"$ne": ""}}',
              "example": '{"id": "admin", "pw": {"$ne": ""}}', "lab": "nosql", "lab_title": "NoSQL 인젝션 실습"},
    "hostreset": {"label": "요청의 Host 값", "placeholder": "evil.example", "example": "evil.example",
                  "lab": "hostreset", "lab_title": "재설정 링크 변조 실습"},
    "crlf": {"label": "언어 설정 값", "placeholder": "ko%0d%0aSet-Cookie: admin=1",
             "example": "ko%0d%0aSet-Cookie: admin=1", "lab": "crlf", "lab_title": "HTTP 헤더 주입 실습"},
    "race": {"label": "동시에 보낼 요청 수(1~10)", "placeholder": "5", "example": "5",
             "lab": "race", "lab_title": "쿠폰 중복 사용 실습"},
    "deserialize": {"label": "불러올 설정 데이터", "placeholder": '{"__type__": "Command", "cmd": "whoami"}',
                    "example": '{"__type__": "Command", "cmd": "whoami"}', "lab": "deserialize",
                    "lab_title": "역직렬화 실습"},
    "fixation": {"label": "공격자가 미리 심은 세션 ID", "placeholder": "attacker123", "example": "attacker123",
                 "lab": "fixation", "lab_title": "세션 고정 실습"},
    "storage": {"label": "저장해 볼 비밀번호", "placeholder": "sunshine", "example": "sunshine",
                "lab": "storage", "lab_title": "비밀번호 저장 실습"},
    "errors": {"label": "조회할 상품 번호", "placeholder": "abc", "example": "abc",
               "lab": "errors", "lab_title": "오류 정보 노출 실습"},
    "csvi": {"label": "CSV 칸에 들어갈 이름", "placeholder": "=1+1", "example": "=1+1",
             "lab": "csvi", "lab_title": "CSV 수식 주입 실습"},
    "logforge": {"label": "로그인에 쓴 아이디", "placeholder": "x%0a10:00:01 LOGIN OK user=admin",
                 "example": "x%0a10:00:01 LOGIN OK user=admin", "lab": "logforge", "lab_title": "로그 위조 실습"},
    "twofa": {"label": "인증번호를 모른 채 열어 볼 주소", "placeholder": "/mypage", "example": "/mypage",
              "lab": "twofa", "lab_title": "2단계 인증 우회 실습"},
    "cachetrick": {"label": "피해자가 여는 주소", "placeholder": "/account/photo.css",
                   "example": "/account/photo.css", "lab": "cachetrick", "lab_title": "웹 캐시 속이기 실습"},
    "graphql": {"label": "보낼 질의", "placeholder": "{ user(id: 2) { passwordHash } }",
                "example": "{ user(id: 2) { passwordHash } }", "lab": "graphql",
                "lab_title": "GraphQL 과다 노출 실습"},
    "takeover": {"label": "호스팅에 만들 사이트 이름", "placeholder": "shop-event", "example": "shop-event",
                 "lab": "takeover", "lab_title": "서브도메인 탈취 실습"},
    "hpp": {"label": "보낼 요청 값", "placeholder": "to=alice-savings&to=mallory",
            "example": "to=alice-savings&to=mallory", "lab": "hpp", "lab_title": "파라미터 중복 실습"},
    "zipslip": {"label": "압축 안의 파일 이름", "placeholder": "../app.py", "example": "../app.py",
                "lab": "zipslip", "lab_title": "Zip Slip 실습"},
    "oauth": {"label": "redirect_uri", "placeholder": "https://app.example.evil.example/",
              "example": "https://app.example.evil.example/", "lab": "oauth",
              "lab_title": "OAuth 리다이렉트 우회 실습"},
    "timing": {"label": "시도할 번호", "placeholder": "0000", "example": "0000", "lab": "timing",
               "lab_title": "타이밍 공격 실습"},
    "xff": {"label": "X-Forwarded-For 값", "placeholder": "198.51.100.7", "example": "198.51.100.7",
            "lab": "xff", "lab_title": "IP 위조 실습"},
    "redos": {"label": "검사할 글", "placeholder": "aaaaaaaaaaaaaaaaaaaaaaaa!",
              "example": "aaaaaaaaaaaaaaaaaaaaaaaa!", "lab": "redos", "lab_title": "ReDoS 실습"},
    "ssrfip": {"label": "호스트", "placeholder": "127.1", "example": "127.1", "lab": "ssrfip",
               "lab_title": "SSRF 차단 우회 실습"},
    "method": {"label": "POST 요청에 붙일 _method 값", "placeholder": "DELETE", "example": "DELETE",
               "lab": "method", "lab_title": "메서드 재정의 실습"},
}


# 아주 긴 입력은 정규식 검사가 오래 걸리므로 앞부분만 쓴다.
MAX_PAYLOAD = 2000

# 공용 템플릿(deep_page.html)으로 그리는 편들
TOPICS.update(deep_more.TOPICS)
DEMO_META.update(deep_more.DEMO_META)
TOPICS.update(deep_more17.TOPICS)
DEMO_META.update(deep_more17.DEMO_META)
TOPICS.update(deep_more18.TOPICS)
DEMO_META.update(deep_more18.DEMO_META)
TOPICS.update(deep_more19.TOPICS)
DEMO_META.update(deep_more19.DEMO_META)
TOPICS.update(deep_more20.TOPICS)
DEMO_META.update(deep_more20.DEMO_META)
TOPICS.update(deep_more21.TOPICS)
DEMO_META.update(deep_more21.DEMO_META)
TOPICS.update(deep_more22.TOPICS)
DEMO_META.update(deep_more22.DEMO_META)
MORE_PAGES = {**deep_more.PAGES, **deep_more17.PAGES, **deep_more18.PAGES, **deep_more19.PAGES, **deep_more20.PAGES, **deep_more21.PAGES, **deep_more22.PAGES}
MORE_DEMOS = {**deep_more.DEMOS, **deep_more17.DEMOS, **deep_more18.DEMOS, **deep_more19.DEMOS, **deep_more20.DEMOS, **deep_more21.DEMOS, **deep_more22.DEMOS}


def register(app, query):
    def run_demo(key, payload):
        """payload를 취약한 버전과 안전한 버전에 각각 넣어 결과를 비교한다.
        실제 셸·네트워크·디스크는 쓰지 않는다(실습과 같은 안전한 시뮬레이션).
        데모는 아이디(또는 호스트·주소)만 받고 비밀번호는 빈 값으로 둔다."""
        if not payload.strip():
            return {"empty": True}
        if key in MORE_DEMOS:
            return MORE_DEMOS[key](payload)

        if key == "sqli":
            # 취약: 입력을 SQL에 그대로 이어 붙인다(비밀번호는 빈 값).
            sql_v = ("SELECT username FROM users_plain "
                     f"WHERE username = '{payload}' AND password = ''")
            try:
                rows = query(sql_v)
                vuln = f"로그인 성공 → {rows[0]['username']}" if rows else "로그인 실패"
            except Exception as exc:  # noqa: BLE001 (DB 오류를 그대로 보여 주는 것이 취약점)
                vuln = f"DB 오류: {exc}"
            # 안전: 아이디는 값으로만 조회하고, 비밀번호(빈 값)를 반드시 확인한다 → 항상 실패.
            rows = query("SELECT username, password_hash FROM users_hashed WHERE username = ?",
                         (payload,))
            if rows and check_password_hash(rows[0]["password_hash"], ""):
                safe = f"로그인 성공 → {rows[0]['username']}"
            else:
                safe = "로그인 실패 (입력을 '값'으로만 찾고, 비밀번호도 확인하므로)"
            return {"code_label": "만들어진 SQL", "code": sql_v, "vuln": vuln, "safe": safe}

        if key == "xss":
            vuln_src = f'<div>검색어: {payload}</div>'
            safe_src = f'<div>검색어: {escape(payload)}</div>'
            # <script>, 태그의 이벤트 핸들러(onload 등), src/href의 javascript: 를 위험으로 본다.
            danger = bool(re.search(
                r"<script\b"
                r"|<[a-z][^>]*[\s/]on\w+\s*="
                r"|<[a-z][^>]*(?:src|href)\s*=\s*[\"']?\s*javascript:",
                payload, re.I))
            if danger:
                vuln = vuln_src + "\n⚠ 취약한 버전은 이 HTML을 그대로 보내 브라우저에서 실행됩니다."
            else:
                vuln = vuln_src + "\n(경고가 없어도, 다른 형태의 공격까지 안전하다는 뜻은 아닙니다.)"
            safe = safe_src + "\n→ 안전한 버전은 글자로 이스케이프해 실행되지 않습니다."
            return {"code_label": "서버가 보내는 HTML", "code": None, "vuln": vuln, "safe": safe}

        if key == "cmdi":
            command = f"ping -c 1 {payload}"
            vuln = fake_shell(command)
            if is_valid_host(payload):
                safe = fake_ping(payload)
            else:
                safe = "호스트 이름 형식이 올바르지 않습니다. (거부)"
            return {"code_label": "만들어진 명령", "code": command, "vuln": vuln, "safe": safe}

        if key == "ssrf":
            vuln = fetch_internal(payload)
            if is_public_http_url(payload):
                safe = fetch_internal(payload)
            else:
                safe = "허용되지 않은 주소입니다. 외부 공개 주소만 가져올 수 있습니다. (거부)"
            return {"code_label": None, "code": None, "vuln": vuln, "safe": safe}

        if key == "access":
            # 취약: 주문 주인을 확인하지 않는다. 안전: 로그인한 사용자(alice)의 것만.
            rows = query("SELECT * FROM orders WHERE id = ?", (payload,))
            if rows:
                o = rows[0]
                vuln = f"주문 {o['id']} · 주인 {o['owner']} · {o['item']} · {o['address']}"
            else:
                vuln = "그런 주문 번호가 없습니다."
            srows = query("SELECT * FROM orders WHERE id = ? AND owner = ?", (payload, CURRENT_USER))
            if srows:
                o = srows[0]
                safe = f"주문 {o['id']} · {o['item']} · {o['address']}"
            else:
                safe = f"접근 거부 ({CURRENT_USER}의 주문이 아니거나 없음)"
            return {"code_label": None, "code": None, "vuln": vuln, "safe": safe}

        if key == "jwt":
            # payload를 role로 삼아, 서명이 'forged'인 가짜 토큰을 만든다.
            token = make_token({"user": "alice", "role": payload}, signature="forged")
            claimed = read_payload(token).get("role", "user")
            # 취약: 서명을 확인하지 않고 payload의 role을 그대로 믿는다.
            if claimed == "admin":
                vuln = f"받아들인 역할 → {claimed}  ⚠ 위조 성공(관리자 권한 획득)"
            else:
                vuln = f"받아들인 역할 → {claimed}  (서명을 확인하지 않고 그대로 받아들임)"
            # 안전: 서명이 틀리면 거부한다.
            safe = "역할 → anonymous (서명이 틀려 거부)"
            return {"code_label": "만들어진 가짜 토큰", "code": token, "vuln": vuln, "safe": safe}

        if key == "redirect":
            # 취약: 어디로든 보낸다. 안전: 우리 사이트 안 경로만 허용.
            vuln = f"이동(302) → {payload}"
            if is_internal_path(payload):
                safe = f"이동(302) → {payload}"
            else:
                safe = "차단: 우리 사이트 안의 경로(/로 시작)만 이동할 수 있습니다."
            return {"code_label": None, "code": None, "vuln": vuln, "safe": safe}

        if key == "ssti":
            # 취약: 입력을 템플릿으로 해석(샌드박스에서 안전하게 계산). 안전: 글자로만 표시.
            # 화면 템플릿이 자동 이스케이프하므로 여기서 payload를 또 이스케이프하지 않는다.
            safe = f"화면 표시 → {payload}  (식이 아니라 글자로만 보여 줌)"
            if ssti_too_heavy(payload):
                vuln = SSTI_BLOCKED_MSG
                return {"code_label": None, "code": None, "vuln": vuln, "safe": safe}
            try:
                result = sandbox_env.from_string(payload).render()
                if result == payload:
                    vuln = f"계산 결과 → {result}  (계산할 식이 없어 그대로)"
                elif result.strip() == "":
                    vuln = "계산 결과 → (빈 값: 샌드박스가 막았거나 없는 이름)  ⚠ 입력이 '식'으로 계산됨"
                else:
                    vuln = f"계산 결과 → {result}  ⚠ 입력이 '식'으로 계산됨"
            except Exception as exc:  # noqa: BLE001
                vuln = f"템플릿 오류: {exc}  ⚠ 입력이 템플릿으로 해석됨"
            return {"code_label": None, "code": None, "vuln": vuln, "safe": safe}

        if key == "traversal":
            # 가상 파일 사전만 읽는다(실제 디스크는 건드리지 않음).
            path = posixpath.normpath(PUBLIC_DIR + payload)
            found = VIRTUAL_FILES.get(path)
            vuln = found if found is not None else "그런 파일이 없습니다."
            if not (path + "/").startswith(PUBLIC_DIR):  # 공개 폴더 자체(.)는 바깥이 아니다
                safe = "접근 거부: 공개 폴더 바깥입니다."
            else:
                safe = found if found is not None else "그런 파일이 없습니다."
            return {"code_label": "계산된 최종 경로", "code": path, "vuln": vuln, "safe": safe}

        if key == "price":
            # 취약: 요청에 담긴 가격을 그대로 계산. 안전: 서버가 가진 가격만 사용.
            sent = to_int(payload, 0)
            return {"code_label": "브라우저가 보내는 값", "code": f"item=노트북&quantity=1&price={payload}",
                    "vuln": f"결제 금액: {sent}원", "safe": f"결제 금액: {PRICES['노트북']}원  (보낸 price는 무시)"}

        if key == "xxe":
            # 가상 파일 사전만 쓰고 실제 XML 파서는 사용하지 않는다.
            return {"code_label": "서버가 받은 XML", "code": payload,
                    "vuln": f"이름: {resolve_xxe(payload) or '(이름이 비었거나 <name> 태그가 없음)'}",
                    "safe": f"이름: {read_name_safely(payload) or '(이름이 비었거나 <name> 태그가 없음)'}  (외부 개체를 해석하지 않음)"}

        if key == "brute":
            # 상태를 저장하지 않고 '한 번에 몇 개 시도'를 계산만 한다.
            guesses = [g.strip() for g in payload.split(",") if g.strip()][:20]
            if not guesses:
                return {"empty": True}
            vuln_log, safe_log = [], []
            for i, guess in enumerate(guesses, 1):
                ok = guess == BOB_PASSWORD
                vuln_log.append(f"{i}. {guess} → {'성공' if ok else '실패'}")
                if ok:
                    break
            for i, guess in enumerate(guesses, 1):
                if i > MAX_FAILURES:
                    safe_log.append(f"{i}. {guess} → 잠김 (확인하지 않음)")
                    continue
                ok = guess == BOB_PASSWORD
                safe_log.append(f"{i}. {guess} → {'성공' if ok else '실패'}")
                if ok:
                    break
            return {"code_label": None, "code": None, "vuln": "\n".join(vuln_log), "safe": "\n".join(safe_log)}

        if key == "mass":
            # 저장하지 않고 '요청이 저장되면 프로필이 어떻게 되는지'만 계산한다.
            sent = dict(parse_qsl(payload, keep_blank_values=True)[:10])
            if not sent:
                return {"empty": True}
            vuln = {"name": "alice", "role": "user", **sent}
            safe = {"name": sent.get("name", "alice"), "role": "user"}
            if "bio" in sent:
                safe["bio"] = sent["bio"]
            show = lambda d: "\n".join(f"{k} = {v}" for k, v in d.items())
            return {"code_label": "서버가 받은 항목", "code": payload, "vuln": show(vuln), "safe": show(safe)}

        if key == "token":
            guess = payload.strip()
            vuln = ("bob의 세션입니다. 번호가 순서대로라 바로 맞혔습니다." if guess == "42"
                    else "내(alice) 세션입니다." if guess == "41" else "없는 세션입니다.")
            safe = "없는 세션입니다. (토큰이 무작위라 숫자를 바꿔 맞힐 수 없음)"
            return {"code_label": "보낸 요청", "code": f"token={guess}", "vuln": vuln, "safe": safe}

        if key == "blind":
            sql = f"SELECT 1 FROM users_plain WHERE username = '{payload}'"
            try:
                vuln = "있음" if query(sql) else "없음"
            except (sqlite3.Error, sqlite3.Warning):
                vuln = "없음  (SQL 오류)"
            safe = "있음" if query("SELECT 1 FROM users_plain WHERE username = ?", (payload,)) else "없음"
            return {"code_label": "만들어진 SQL", "code": sql, "vuln": vuln, "safe": safe}

        if key == "cors":
            origin = payload.strip()
            if not is_origin(origin):
                msg = "Origin 형식이 아닙니다. https://evil.example처럼 입력하세요."
                return {"code_label": None, "code": None, "vuln": msg, "safe": msg}
            def show(headers):
                lines = [f"{k}: {v}" for k, v in headers.items()] or ["(허용 헤더 없음)"]
                lines.append("→ 응답을 읽을 수 있음" if browser_allows_read(origin, headers) else "→ 브라우저가 막음")
                return "\n".join(lines)
            return {"code_label": "보낸 요청 헤더", "code": f"Origin: {origin}",
                    "vuln": show(reflect_cors(origin)), "safe": show(allowlist_cors(origin))}

        if key == "nosql":
            data = parse_login(payload)
            if data is None:
                msg = "JSON 객체 형식이 아닙니다."
                return {"code_label": None, "code": None, "vuln": msg, "safe": msg}
            if has_unsupported_operator(data):
                return {"code_label": "받은 요청", "code": payload, "vuln": NOSQL_UNSUPPORTED,
                        "safe": "로그인 실패"}
            def show(user):
                return f"로그인 성공: {user}" if user else "로그인 실패"
            return {"code_label": "받은 요청", "code": payload,
                    "vuln": show(nosql_login_unsafe(data)), "safe": show(nosql_login_safe(data))}

        if key == "hostreset":
            host = payload.strip()[:100]
            return {"code_label": "보낸 요청 헤더", "code": f"Host: {host}",
                    "vuln": reset_link_unsafe(host), "safe": reset_link_safe(host)}

        if key == "crlf":
            safe = headers_safe(payload)
            return {"code_label": None, "code": None, "vuln": headers_unsafe(payload),
                    "safe": safe if safe is not None else "줄바꿈이 들어 있어 거부했습니다."}

        if key == "race":
            count = clamp_count(payload.strip())
            return {"code_label": "보낸 요청", "code": f"쿠폰 사용 요청 {count}개를 동시에",
                    "vuln": f"할인 합계: {redeem_unsafe(count)}원", "safe": f"할인 합계: {redeem_safe(count)}원"}

        if key == "deserialize":
            data = parse_object(payload)
            if data is None:
                msg = "JSON 객체 형식이 아닙니다."
                return {"code_label": None, "code": None, "vuln": msg, "safe": msg}
            return {"code_label": "받은 데이터", "code": payload,
                    "vuln": load_unsafe(data), "safe": load_safe(data)}

        if key == "fixation":
            sid = payload.strip()[:60]
            def show(issued):
                result = "공격자가 alice 계정에 들어감" if issued == sid else "공격자의 ID는 아무 권한 없음"
                return f"로그인 뒤 세션 ID: {issued}\n→ {result}"
            return {"code_label": "공격자가 심은 ID", "code": sid,
                    "vuln": show(session_after_login_unsafe(sid)), "safe": show(session_after_login_safe(sid))}

        if key == "storage":
            pw = payload[:100]
            def twice(fn):
                return f"alice에게 저장: {fn(pw)}\nbob에게 저장:   {fn(pw)}"
            return {"code_label": "두 사용자가 같은 비밀번호를 쓸 때", "code": pw,
                    "vuln": twice(weak_hash), "safe": twice(strong_hash)}

        if key == "errors":
            item_id = payload[:100]
            return {"code_label": "보낸 요청", "code": f"id={item_id}",
                    "vuln": find_item_unsafe(item_id), "safe": find_item_safe(item_id)}

        if key == "csvi":
            name = payload[:200]
            return {"code_label": "입력한 이름", "code": name,
                    "vuln": csv_text(cell_unsafe(name)), "safe": csv_text(cell_safe(name))}

        if key == "logforge":
            name = payload[:200]
            return {"code_label": "입력한 아이디", "code": name,
                    "vuln": log_line_unsafe(name), "safe": log_line_safe(name)}

        if key == "twofa":
            path = payload.strip()[:100]
            state = {"password_ok": True, "otp_ok": False}
            return {"code_label": "비밀번호만 통과한 상태에서 요청", "code": f"GET {path}",
                    "vuln": open_page_unsafe(path, state), "safe": open_page_safe(path, state)}

        if key == "cachetrick":
            path = payload.strip()[:100]
            def show(result):
                page, cached = result
                got = page if cached else "로그인이 필요합니다."
                return f"피해자 화면: {page}\n캐시에 저장: {'예' if cached else '아니요'}\n공격자가 받는 것: {got}"
            return {"code_label": "피해자가 여는 주소", "code": path,
                    "vuln": show(visit_unsafe(path)), "safe": show(visit_safe(path))}

        if key == "graphql":
            text = payload.strip()[:300]
            def dump(data):
                return json.dumps(data, ensure_ascii=False)
            return {"code_label": "alice가 보낸 질의", "code": text,
                    "vuln": dump(graphql_unsafe(text)), "safe": dump(graphql_safe(text))}

        if key == "takeover":
            name = payload.strip().lower()[:30]
            if not NAME_RE.fullmatch(name):
                notice = "이름에는 영문 소문자, 숫자, -만 쓸 수 있습니다."
                return {"code_label": "호스팅에 만들 이름", "code": name, "vuln": notice, "safe": notice}
            return {"code_label": "호스팅에 만든 사이트", "code": f"{name}.pages.example",
                    "vuln": visit_event_unsafe(name), "safe": visit_event_safe(name)}

        if key == "hpp":
            raw = payload.strip()[:200]
            return {"code_label": "서버가 받은 값", "code": raw,
                    "vuln": transfer_unsafe(raw), "safe": transfer_safe(raw)}

        if key == "zipslip":
            name = payload.strip()[:100]
            kept = extract_target_safe(name)
            return {"code_label": "압축 안의 이름", "code": name,
                    "vuln": f"풀리는 위치: {extract_target_unsafe(name)}",
                    "safe": f"풀리는 위치: {kept}" if kept else "업로드 폴더 밖이라 풀지 않습니다."}

        if key == "oauth":
            uri = payload.strip()[:200]
            return {"code_label": "요청한 redirect_uri", "code": uri,
                    "vuln": authorize_unsafe(uri), "safe": authorize_safe(uri)}

        if key == "timing":
            guess = payload.strip()[:8]
            def show(result):
                ok, elapsed = result
                return f"{'맞았습니다' if ok else '틀렸습니다'}. 응답 시간 {elapsed}ms"
            return {"code_label": "시도한 번호", "code": guess,
                    "vuln": show(check_pin_unsafe(guess)), "safe": show(check_pin_safe(guess))}

        if key == "xff":
            value = payload.strip()[:100]
            def show(result):
                return f"센 주소: {result[0]}. {result[1]}"
            return {"code_label": "요청 헤더", "code": f"X-Forwarded-For: {value}",
                    "vuln": show(attempt_unsafe(value)), "safe": show(attempt_safe(value))}

        if key == "redos":
            text = payload.strip()
            if len(text) > MAX_TEXT:
                return {"code_label": "검사한 글", "code": text[:MAX_TEXT], "vuln": TOO_LONG, "safe": TOO_LONG}
            return {"code_label": "검사한 글", "code": text,
                    "vuln": f"{describe(steps_unsafe(text))} 확인", "safe": f"{describe(steps_safe(text))} 확인"}

        if key == "ssrfip":
            host = payload.strip()[:60]
            return {"code_label": "요청한 호스트", "code": host,
                    "vuln": fetch_unsafe(host), "safe": fetch_safe(host)}

        if key == "method":
            override = payload.strip().upper()[:10]
            return {"code_label": "보낸 요청", "code": f"POST /notice  _method={override}",
                    "vuln": handle_unsafe("POST", override)[0], "safe": handle_safe("POST", override)[0]}

        return None

    @app.get("/deep")
    def deep_index():
        # OWASP 항목 순서로 묶어, 편이 많아져도 찾기 쉽게 한다.
        names = {name.split()[0]: name for name, *_ in learn.OWASP}
        groups = {}
        for key, meta in TOPICS.items():
            groups.setdefault(meta[3], []).append((key, *meta))
        return render_template("deep_index.html", total=len(TOPICS),
                               groups=[(code, names.get(code, code), groups[code]) for code in sorted(groups)])

    @app.route("/deep/<key>", methods=["GET", "POST"])
    def deep_topic(key):
        meta = TOPICS.get(key)
        if not meta:
            abort(404)
        title, summary, severity, owasp, template = meta
        demo = None
        if key in DEMO_META:
            demo = {"key": key, **DEMO_META[key]}
            if request.method == "POST":
                payload = request.form.get("payload", "")[:MAX_PAYLOAD]
                demo["payload"] = payload
                demo["result"] = run_demo(key, payload)
        return render_template(template, title=title, summary=summary,
                               severity=severity, owasp=owasp, key=key, demo=demo,
                               page=MORE_PAGES.get(key))
