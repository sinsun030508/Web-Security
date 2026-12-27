"""길이를 세고 자르는 규칙과 살펴보기. 기대값은 진짜 Node 22, Go 1.27, PHP 8.3, 자바 21, 루비 3.3, MySQL 8.0, PostgreSQL 16에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study97 import CODE, HEAD_LONG, VALUES
from lab.code_base import HELP
from lab.code_check import check_code
from lab.length_rules import count, cut, seen
from lab.length_tool import FAMILY, SAMPLE, look_lengths


@pytest.mark.parametrize("text, told", [
    ("abc", (3, 3, 3, 3)), ("가각", (6, 2, 2, 2)), ("\U0001f600", (4, 2, 1, 1)), (FAMILY, (18, 8, 5, 1)), ("e\u0301", (3, 2, 2, 1)), ("\u1100\u1161\u11a8\u1100\u1161\u11a8", (18, 6, 6, 2)), ("\U0001f1f0\U0001f1f7\U0001f1fa", (12, 6, 3, 2)),
    ("\r\n", (2, 2, 2, 1)), ("\u304c\u0e33", (6, 2, 2, 1)), ("\U0001f467\u200d\u200d\U0001f468", (14, 6, 4, 2)), ("\U0001f44d\U0001f3fd", (8, 4, 2, 1)), ("a\U0001f3fd", (5, 3, 2, 1)), ("\u200d\u2122", (6, 2, 2, 2)), ("\n\u0301", (3, 2, 2, 2)), ("1\ufe0f\u20e3", (7, 3, 3, 1)),
])
def test_counts(text, told):
    assert tuple(count(text).values()) == told and "".join(seen(text)) == text


@pytest.mark.parametrize("way, text, n, left", [
    ("unit", "ab\U0001f600", 3, "ab\ufffd"), ("byte", "가나", 4, "가\ufffd"), ("code", "ab\U0001f600c", 3, "ab\U0001f600"), ("loose", "abcdef", 3, "abc"), ("old", "a\U0001f600bc", 3, "a?b"), ("strict", "abcd", 3, None), ("strict", "abc  \n", 3, "abc"),
    ("pg", "abc  ", 3, "abc"), ("pg", "abc\n", 3, None), ("cast", "abcd", 3, "abc"), ("strict", "abc", 3, "abc"),
])
def test_cuts(way, text, n, left):
    assert cut(way, text, n) == left


def titles(text):
    return {f.title: f.severity for f in look_lengths(text).findings}


def test_findings():
    assert titles("칸: 20\nhaneul\n") == {} == titles("hello\n가나다\n비밀번호: 짧은 것\n")
    assert list(titles(SAMPLE).values()) == ["높음", "높음", "중간", "중간", "낮음"]
    assert "서로 다른 값인데 bcrypt에게는 같음" not in titles("bcrypt: " + "a" * 71 + "b\nbcrypt: " + "a" * 71 + "c")
    assert titles("bcrypt: " + "a" * 72) == {} and titles("bcrypt: " + "a" * 73) == {"bcrypt가 읽는 72바이트보다 김": "중간"}
    assert titles("a" + "\u0301" * 40) == {"몇 글자로 보이지만 속은 훨씬 김": "중간"}
    assert titles("칸: 5\nadmin\nadmin\n") == {}
    looked = look_lengths(VALUES)
    first, = [f for f in looked.findings if f.severity == "높음"]
    assert [s.counts["byte"] for s in looked.seen[:2]] == [len(HEAD_LONG), 40] and len(HEAD_LONG) > 72 and len(first.proof) == 2
    for text in ("", "칸: 3", "a\n" * 31, "a" * 2001, "\ud800"):
        with pytest.raises(ValueError):
            look_lengths(text)


def test_page_hides_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/length").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/length", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "거절" in page and "넘침" in page
    page = client.post("/tools/length", data={"csrf_token": "t", "text": "칸: 3\n비밀번호: 고양이발바닥\n토큰: zebra-nine"}).get_data(as_text=True)
    results = page.split("짚을 곳", 1)[1]
    assert "고양이" not in results and "zebra" not in results and "****" in results
    assert tool_for_text(SAMPLE) == tool_for_text(VALUES) == "length_tool"
    assert tool_for_text("가나다\n") != "length_tool"


def found(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "bcryptjoin"]


@pytest.mark.parametrize("lang, code, line", [
    ("js", CODE, 9), ("js", "const ok = await bcrypt.compare(user.id + user.email + password, hash);\n", 1), ("js", "const hash = bcrypt.hashSync(`${email}:${password}`, 10);\n", 1),
    ("python", 'sealed = bcrypt.hashpw(f"{user.email}{password}".encode(), bcrypt.gensalt())\n', 1), ("python", 'sealed = bcrypt.hashpw((email + password).encode("utf-8"), bcrypt.gensalt())\n', 1), ("python", 'line = email + ":" + password\nok = bcrypt.checkpw(line.encode(), sealed)\n', 2),
    ("php", "<?php $h = password_hash($user->email . $password, PASSWORD_DEFAULT);\n", 1), ("php", '<?php $h = password_hash("{$email}:{$password}", PASSWORD_BCRYPT);\n', 1),
    ("ruby", 'sealed = BCrypt::Password.create("#{email}#{password}")\n', 1), ("ruby", 'ok = BCrypt::Password.new(sealed) == "#{email}#{password}"\n', 1),
    ("go", "h, err := bcrypt.GenerateFromPassword([]byte(user.Email+password), 12)\n", 1), ("go", "err := bcrypt.CompareHashAndPassword(sealed, []byte(user.Email+password))\n", 1), ("go", 'h, err := bcrypt.GenerateFromPassword([]byte(fmt.Sprintf("%s:%s", email, password)), 12)\n', 1),
    ("java", "String h = BCrypt.hashpw(user.getEmail() + password, BCrypt.gensalt());\n", 1), ("java", "String h = passwordEncoder.encode(email + password);\n", 1), ("kotlin", 'val h = passwordEncoder.encode("$email:$password")\n', 1),
    ("cs", 'var h = BCrypt.Net.BCrypt.HashPassword($"{email}:{password}");\n', 1), ("rust", 'let h = bcrypt::hash(format!("{}:{}", email, password), 12)?;\n', 1),
])
def test_joined_values(lang, code, line):
    assert line in found(code, lang)


@pytest.mark.parametrize("lang, code", [
    *HELP["bcryptjoin"][4].items(), ("js", "const hash = await bcrypt.hash(password + PEPPER, 10);\n"), ("js", "const hash = await bcrypt.hash(password + process.env.PEPPER, 10);\n"), ("js", "const hash = await bcrypt.hash(hmac(email + password), 10);\n"), ("js", "const hash = await bcrypt.hash(`${password}`, 10);\n"),
    ("js", "if (Buffer.byteLength(email + password) > 72) throw new Error();\nconst hash = await bcrypt.hash(email + password, 10);\n"), ("php", "<?php $h = password_hash($email . $password, PASSWORD_ARGON2ID);\n"), ("python", 'sealed = bcrypt.hashpw("{a}{b}".encode(), salt)\n'), ("ruby", "ok = BCrypt::Password.new(user.sealed) == password && user.a + user.b\n"),
    ("cs", "var h = BCrypt.Net.BCrypt.EnhancedHashPassword(email + password);\n"), ("js", "// bcrypt.hash(email + password, 10)\n"), ("go", "err := bcrypt.CompareHashAndPassword(sealed, []byte(password))\n"),
])
def test_password_alone(lang, code):
    assert found(code, lang) == []
