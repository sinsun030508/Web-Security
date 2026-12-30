"""메일 주소를 프로그램마다 읽는 규칙과 살펴보기. 기대값은 진짜 파이썬 3.13, Nodemailer 7.0.6, Go 1.27, PHP 8.3, 루비 3.3에서 본 것이다. 메일은 보내지 않는다."""

import pytest

from lab.address_rules import PROGRAMS, read
from lab.address_tool import SAMPLE, look_addresses
from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study95 import WAITING
from lab.code_base import HELP
from lab.code_check import check_code

A, B = "a@evil.example", "b@corp.example"


@pytest.mark.parametrize("text, told", [
    (B, [[B]] * 5), ('"a@evil.example x"@corp.example', [['"a@evil.example x"@corp.example'], [A], ["a@evil.example x@corp.example"], [], []]), ('"a@evil.example"@corp.example', [['"a@evil.example"@corp.example'], ["a@evil.example@corp.example"], ["a@evil.example@corp.example"], ['"a@evil.example"@corp.example'], []]),
    (f'"{B}" <{A}>', [[A], [A], [A], [], []]), (f"{B} <{A}>", [[], [A], [], [], []]), (f"{A},{B}", [[], [A, B], [], [], []]), (f"{A}@corp.example", [[], [f"{A}@corp.example"], [], [], []]), (f"({B}) {A}", [[A], [A], [], [], []]), (f"{A} ({B})", [[A], [A], [A], [], []]),
    ("a(x)@corp.example", [["a@corp.example"], ["a@corp.example"], [], [], []]), ("a@corp", [["a@corp"]] * 3 + [[], ["a@corp"]]), ("a..b@corp.example", [["a..b@corp.example"]] * 2 + [[], [], ["a..b@corp.example"]]), ("a@[127.0.0.1]", [[], *[["a@[127.0.0.1]"]] * 3, []]), ("a@corp.example.", [["a@corp.example."]] * 2 + [[], [], []]),
    (f"x:{A},{B};", [[], [A, B], [], [], []]), ("<b", [["b"], [], [], [], []]), ("=?utf-8?q?x?=((c))<b@corp.example>", [[B], [B], [], [], []]), ("x ((c))<b@corp.example>", [[B], [B], [B], [], []]), (f"{A}\0@corp.example", [[], [f"{A}@corp.example"], [], [], []]), ("a@-corp.example", [["a@-corp.example"]] * 3 + [[], []]),
])
def test_who_each_program_reads(text, told):
    assert [read(name, text) for name in PROGRAMS] == told


def titles(text):
    return {f.title: f.severity for f in look_addresses(text).findings}


AWAY = "회사 메일로 확인됐는데 다른 곳으로 감"


def test_findings():
    home = "도메인: haneul.example\n"
    assert titles(home + "a+b@haneul.example\nminji@haneul.example\n") == {} == titles("a@b.example\n")
    looked = look_addresses(SAMPLE)
    assert [f.severity for f in looked.findings].count("높음") == 6 and looked.home == "haneul.example"
    assert not any(ok for _label, ok in look_addresses(home + "a@outside.example").seen[0].checks)
    for row, passed in (("a@nothaneul.example", 'endsWith("haneul.example")'), ("a@haneul.example.evil.example", 'includes("@haneul.example")'), ('"a@haneul.example@b"@evil.example', 'split("@")[1]'), ('"a@evil.example x"@haneul.example', 'split("@").pop()')):
        finding = look_addresses(home + row).findings[0]
        assert finding.title == AWAY and passed in "\n".join(finding.proof), row
    assert titles('"a@evil.example x"@haneul.example')["프로그램마다 다른 도메인으로 읽음"] == "높음"
    assert titles("a@evil.example, b@corp.example") == {"한 칸에 넣은 글이 여러 사람에게 감": "중간"} and titles("a@corp") == {"받는 곳과 거절하는 곳이 갈림": "낮음"}
    for text in ("", "hello", "a@b\n" * 31, "a" * 501 + "@b"):
        with pytest.raises(ValueError):
            look_addresses(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/address").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/address", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "막힘" in page and "visitor@outside.example" in page
    assert tool_for_text(SAMPLE) == tool_for_text(WAITING) == tool_for_text('"a@x.example b"@y.example') == "address_tool"
    assert tool_for_text("a@b.example\n") != "address_tool"


def found(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "maildomain"]


@pytest.mark.parametrize("lang, code", [
    ("js", 'if (!user.email.endsWith("corp.example")) return;\n'), ("js", 'const ok = email.includes("@corp.example");\n'), ("js", 'const ok = /@corp\\.example/.test(email);\n'), ("js", 'const host = email.split("@")[1];\nif (host !== HOME) throw new Error();\n'), ("js", 'if (ALLOWED.includes(email.split("@")[1])) join();\n'), ("js", 'if (email.split("@", 2)[1] === HOME) join();\n'),
    ("python", 'if "@corp.example" in email:\n    join()\n'), ("python", 'domain = email.split("@")[1]\nif domain not in ALLOWED:\n    stop()\n'), ("java", 'if (email.contains("@corp.example")) { join(); }\n'), ("kotlin", 'val ok = email.split("@")[1] == HOME\n'), ("cs", 'if (email.EndsWith("corp.example")) Join();\n'),
    ("php", "<?php if (str_ends_with($email, 'corp.example')) { join(); }\n"), ("php", "<?php if (strpos($user->email, '@corp.example') !== false) { join(); }\n"), ("php", "<?php if (explode('@', $email)[1] === $home) { join(); }\n"), ("ruby", 'join if email.end_with?("corp.example")\n'), ("go", 'if strings.HasSuffix(user.Email, "corp.example") {\n}\n'), ("go", 'if strings.Split(email, "@")[1] == home {\n}\n'),
])
def test_loose_domain_checks(lang, code):
    assert found(code, lang) == [1]


@pytest.mark.parametrize("lang, code", [
    *HELP["maildomain"][4].items(), ("js", 'if (!email.endsWith("@corp.example")) return;\n'), ("js", 'if (email.endsWith(".corp.example")) join();\n'), ("js", 'const host = email.split("@")[1];\nshow(host);\n'), ("python", 'if email.split("@", 2)[1] == HOME:\n    join()\n'), ("js", 'const ok = /@corp\\.example$/.test(email);\n'),
    ("js", 'if (url.endsWith("corp.example")) go();\n'), ("js", '// email.includes("@corp.example")\n'), ("js", 'const name = email.split("@")[0];\nif (name === "a") go();\n'),
])
def test_exact_domain_checks(lang, code):
    assert found(code, lang) == []
