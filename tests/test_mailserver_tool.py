"""메일 서버 설정 살펴보기."""

import re
import time

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import mailserver_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code
from lab.key_tool import letters
from lab.mailserver_tool import GOOD_DOVECOT, GOOD_POSTFIX, is_mailserver, look_mailserver, protocols, sample_mailserver, wide
from lab.regex_check import LOOKS, judge

RELAY, BROAD, NEAR, DEAD, FORGED, PLAIN, ANON, ON25, OWNER, SKIPPED, IN, OUT, XCLIENT, OLD, SECRET, CATCH = "아무나 이 서버로 메일을 보냄(오픈 릴레이)", "인터넷의 넓은 주소를 믿음", "안쪽 네트워크는 로그인 없이 보냄", "메일을 하나도 받지 않게 됨", "지어낼 수 있는 값으로 통과시킴", "암호화하지 않고 비밀번호를 받음", "이름 없는 로그인을 받음", "서버끼리 쓰는 문에서 로그인을 받음", "로그인한 사람이 남의 이름으로 보냄", "로그인하면 건너뛰는 확인", "오는 메일을 암호화하지 않음", "보내는 메일을 암호화하지 않음", "보낸 곳의 주소를 지어낼 수 있음", "옛 암호화 방식을 받아 줌", "설정에 비밀번호를 적음", "없는 계정의 메일도 받음"
CHANGED, NOTE, TYPO, PIPE_ROOT, PIPE_SHELL = "아래의 줄이 위의 값을 바꿈", "뒤에 붙인 설명이 값이 됨", "이름이 틀려서 쓰이지 않는 설정", "메일이 올 때 root로 프로그램을 실행함", "메일 주소가 명령에 들어감"
NO_TLS, LOGGED, TRUSTED, MASTER, NO_CHECK, CLEAR = "메일함을 여는 문을 암호화하지 않음", "기록에 비밀번호가 남음", "이 주소에서는 암호화하지 않아도 된다고 믿음", "모두의 메일함을 여는 계정이 있음", "비밀번호를 확인하지 않음", "비밀번호를 그대로 저장함"
BASE = "compatibility_level = 3.6\nmydestination = shop.example\nsmtpd_tls_security_level = may\nsmtp_tls_security_level = may\n"
LOGIN = "smtp inet n - y - - smtpd\n587 inet n - y - - smtpd -o smtpd_sasl_auth_enable=yes -o smtpd_tls_security_level=encrypt "
MAPS = "smtpd_sender_login_maps = hash:/a\n"
PASS = letters(16, 11)


def titles(text):
    return {f.title: f.severity for f in look_mailserver(text).findings}


@pytest.mark.parametrize("text, expected", [
    # 아래의 열림과 닫힘은 Postfix 3.8.6에 직접 물어본 답과 같다
    ("", {}), ("mynetworks = 0.0.0.0/0", {RELAY: "높음"}), ("mynetworks = 0.0.0.0/1 128.0.0.0/1", {RELAY: "높음"}), ("mynetworks = 0.0.0.0/0\nsmtpd_relay_restrictions = reject_unauth_destination", {}), ("mynets = 0.0.0.0/0\nmynetworks = 127.0.0.1 ${mynets}", {RELAY: "높음"}), ("mynetworks = 10.0.0.1/32\n# 설명\n\n  0.0.0.0/0", {RELAY: "높음"}),
    ("mynetworks = 0.0.0.0/0\nsmtpd_sender_restrictions = reject", {}), ("relay_domains = static:all", {RELAY: "높음"}), ("relay_domains = far.example", {}), ("smtpd_relay_restrictions = check_client_access static:ok, reject", {RELAY: "높음"}), ("smtpd_relay_restrictions = permit_mynetworks, reject", {}),
    ("smtpd_relay_restrictions = permit", {DEAD: "중간"}), ("smtpd_relay_restrictions = permit, reject_unauth_destination", {DEAD: "중간"}), ("smtpd_relay_restrictions = permit\nsmtpd_recipient_restrictions = permit_mynetworks, reject", {}), ("smtpd_relay_restrictions = warn_if_reject reject_unauth_destination", {DEAD: "중간"}), ("smtpd_relay_restrictions = permit_mynetworks reject_unauth_destination, permit", {}),
    ("mynetworks = 203.0.0.0/8", {BROAD: "높음"}), ("mynetworks = 203.0.113.0/24", {}), ("mynetworks = 127.0.0.1 192.168.0.0/16", {NEAR: "낮음"}), ("mynetworks = 192.168.0.5", {}), ("smtpd_relay_restrictions = check_sender_access hash:/a, reject_unauth_destination", {FORGED: "중간"}), ("smtpd_relay_restrictions = reject_unauth_destination, check_sender_access hash:/a", {}),
    ("smtpd_authorized_xclient_hosts = 0.0.0.0/0", {XCLIENT: "높음"}), ("smtpd_tls_protocols = !SSLv2", {OLD: "중간"}), ("smtpd_tls_protocols = >=TLSv1", {}), ("smtpd_tls_mandatory_protocols = >=TLSv1", {}), (f"smtp_sasl_password_maps = static:kim:{PASS}", {SECRET: "높음"}), ("smtp_sasl_password_maps = hash:/a", {}), ("local_recipient_maps =", {CATCH: "낮음"}),
    ("mynetworks = 127.0.0.1\nmynetworks = 127.0.0.2", {CHANGED: "중간"}), ("smtpd_tls_auth_only = yes # 꼭", {NOTE: "중간"}), ("mynetwork = 127.0.0.1", {TYPO: "중간"}), ("lmtp_tls_protocols = a\nsmtpd_data_restrictions = b", {}), ("smtp_tls_security_level =", {OUT: "중간"}), ("smtpd_tls_security_level =", {IN: "중간"}),
    ("smtpd_sasl_auth_enable = yes\nsmtpd_tls_auth_only = yes", {ON25: "낮음", OWNER: "중간"}), ("smtpd_sasl_auth_enable = yes\nsmtpd_sender_restrictions = reject_sender_login_mismatch\n" + MAPS, {PLAIN: "중간", ON25: "낮음"}), ("smtpd_sasl_auth_enable = yes\nsmtpd_tls_security_level =", {PLAIN: "높음", ON25: "낮음", OWNER: "중간", IN: "중간"}),
    (MAPS + LOGIN + "-o smtpd_sender_restrictions=reject_sender_login_mismatch", {}), (MAPS + LOGIN + "-o { smtpd_sender_restrictions = permit_sasl_authenticated, reject_sender_login_mismatch }", {SKIPPED: "중간"}), (LOGIN + "-o smtpd_sender_restrictions=reject_sender_login_mismatch", {OWNER: "중간"}), (MAPS + LOGIN + "\n  -o smtpd_sender_restrictions=reject_sender_login_mismatch\n  -o smtpd_sasl_security_options=", {ANON: "높음"}), (MAPS + LOGIN + "-o smtpd_sender_restrictions=reject_sender_login_mismatch -o smtpd_tls_mandatory_protocols=>=TLSv1", {OLD: "낮음"}),
    ("a unix - n n - - pipe\n  flags=R user=root argv=/a ${recipient}", {PIPE_ROOT: "높음"}), ("a unix - n n - - pipe user=b argv=/bin/sh -c /x/${recipient}", {PIPE_SHELL: "높음"}), ("a unix - n n - - pipe user=b argv=/x ${recipient}", {}),
])
def test_postfix(text, expected):
    names = set(re.findall(r"^(\w+) =", text, re.M))
    base = "".join(row + "\n" for row in BASE.splitlines() if row.split(" ")[0] not in names)  # 두 번 적은 것이 되지 않게
    assert titles(base + text + "\n") == expected


@pytest.mark.parametrize("text, expected", [
    ("ssl = required", {}), ("ssl = yes\ndisable_plaintext_auth = no", {PLAIN: "높음"}), ("ssl = required\ndisable_plaintext_auth = no # 시험", {}), ("ssl = no", {NO_TLS: "중간"}), ("auth_allow_cleartext = yes", {PLAIN: "높음"}), ("ssl_min_protocol = TLSv1", {OLD: "낮음"}), ("ssl_min_protocol = TLSv1.2", {}),
    ("auth_verbose_passwords = plain", {LOGGED: "높음"}), ("auth_verbose_passwords = sha1:6", {}), ("auth_debug_passwords = yes", {LOGGED: "높음"}), ("login_trusted_networks = 10.0.0.0/8", {TRUSTED: "낮음"}), ("login_trusted_networks = 0.0.0.0/0", {TRUSTED: "높음"}), ("auth_master_user_separator = *", {MASTER: "낮음"}),
    ("passdb {\n driver = static\n args = nopassword=yes\n}", {NO_CHECK: "높음"}), ("passdb {\n args = scheme=PLAIN /etc/a\n}", {CLEAR: "높음"}), ("passdb {\n args = scheme=ARGON2ID /etc/a\n}", {}), (f"passdb {{\n args = password={PASS}\n}}", {SECRET: "높음"}), ("userdb {\n args = uid=vmail password=%w\n}", {}),
])
def test_dovecot(text, expected):
    assert titles("auth_mechanisms = plain\n" + text + "\n") == expected


def test_small_parts():
    assert wide("static:all")[0] and wide("[::]/0")[0] and not wide("!10.0.0.1, 10.0.0.0/8")[0] and wide("127.0.0.0/8 [::1]/128") == (False, [], [])
    assert protocols(">=TLSv1.2") == {"TLSv1.2", "TLSv1.3"} and protocols("TLSv1.2 TLSv1.3") == {"TLSv1.2", "TLSv1.3"} and "SSLv3" not in protocols("!SSLv2, !SSLv3")


def test_mail_headers_in_php():
    def keys(line):
        return {i.key for i in check_code("<?php\n$name = $_POST['name'];\n" + line, lang="php").issues}
    assert keys('mail($to, "a", $body, "X-Name: $name");') == {"mailhead"} and keys('mail($to, "a", $body, "From: " . $_POST["m"]);') == {"mailhead"}
    for line in ('mail($to, "a", $body, ["X-Name" => $name]);', 'mail($to, $name, $name);', 'mail($to, "a", $name, "From: a@b.example");', 'mail($to, "a", $b, "From: " . filter_var($name, FILTER_VALIDATE_EMAIL));', '$box->mail($to, "a", $b, "X: $name");'):
        assert "mailhead" not in keys(line), line


def test_secrets_are_never_shown(client):  # noqa: F811
    page = send(client, "/tools/mailserver", text=f"{BASE}smtp_sasl_password_maps = inline:{{a=kim:{PASS}}}\nsmtp_sasl_password_mapz = {PASS}\na unix - n n - - pipe user=root argv=/a --password={PASS}\npassdb {{\n args = password={PASS} nopassword\n}}\n").get_data(as_text=True)
    assert SECRET in page and PIPE_ROOT in page and NO_CHECK in page and PASS not in page


def test_routes(client):  # noqa: F811
    for text in (sample_mailserver(), GOOD_POSTFIX, GOOD_DOVECOT, BASE):
        assert is_mailserver(text) and tool_for_text(text) == "mailserver_tool"
    assert tool_for_file("main.cf", BASE.encode()) == tool_for_file("dovecot.conf", GOOD_DOVECOT.encode()) == "mailserver_tool"
    assert not any(is_mailserver(t) for t in ("[mysqld]\nport = 3306\n", "ssl = on\nport = 5432\n", "myhostname = a\n", "const mynetworks = [];\nlet a = 1;\nlet relayhost = 2;\nfoo();\n"))
    page = send(client, "/tools/mailserver", sample="1").get_data(as_text=True)
    assert all(t in page for t in (RELAY, PLAIN, LOGGED, SKIPPED, CHANGED, TYPO))
    assert "찾지 못했습니다" in send(client, "/tools/mailserver", text="안녕").get_data(as_text=True)


def test_rules_do_not_explode():
    for rule in vars(mailserver_tool).values():
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern


def test_large_input_is_fast():
    start = time.time()
    many = "a = $b $b $b $b $b $b\nb = $c $c $c $c $c $c\nc = $a $a $a $a $a\n"
    for text in (BASE * 2500, many + "mynetworks = $a\n" + BASE, "smtp inet n - y - - smtpd\n" * 9000, "smtp inet n - y - - smtpd " + "-o " * 1500 + "\n" + BASE, BASE + "mynetworks = " + "10.0.0.1 " * 40_000, "a = b\n" + " c\n" * 11_000, "".join(f"smtpd_x{i} = 1\n" for i in range(11_000)), "a {\n" * 11_000, "passdb {\nargs = " + "password=" * 500 + "\n}\n", BASE + "smtpd_relay_restrictions = " + "\n ".join(["permit_mynetworks"] * 9000) + "\nx unix - n n - - pipe argv=sh " + "-c " * 1500):
        is_mailserver(text)
        try:
            look_mailserver(text)
        except ValueError:
            pass
    assert time.time() - start < 40
