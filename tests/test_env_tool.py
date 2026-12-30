""".env 살펴보기와 환경 변수가 없을 때 적힌 비밀 값을 쓰는 코드를 확인한다. 읽은 값은 진짜 프로그램 다섯 가지와 견준 것이다."""

import time

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study111 import ENV
from lab.code_base import HELP
from lab.code_check import check_code
from lab.env_rules import read_all
from lab.env_tool import SAMPLE_BASH, SAMPLE_CUT, SAMPLE_QUOTE, as_text, look_env

STOP, RUN = "멈춤", "명령"


def five(line):
    out = []
    for name, read in read_all(line).items():
        out.append(STOP if read.error else RUN if name == "bash" and read.runs else read.values.get("PW"))
    return tuple(out)


@pytest.mark.parametrize("line, values", [
    ("PW=a#b", ("a#b", "a#b", "a", "a#b", "a#b")), ("PW=a #b", ("a #b", "a", "a", "a", "a")), ('PW="a b"', ('"a b"', "a b", "a b", "a b", "a b")), ("PW=a$b", ("a$b", "a", "a$b", "a$b", "a")),
    ("PW='a$b'", ("'a$b'", "a$b", "a$b", "a$b", "a$b")), ("PW='${X}a'", ("'${X}a'", "${X}a", "${X}a", "a", "${X}a")), ("PW=a b", ("a b", "a b", "a b", "a b", RUN)), ("PW = a", (STOP, "a", "a", "a", RUN)), ("PW=#a", ("#a", "#a", "", "#a", "#a")),
    (r'PW="a\nb"', (r'"a\nb"', "a\nb", "a\nb", "a\nb", r"a\nb")), ("PW=a \r\n", ("a ", "a", "a", "a", RUN)), ("PW=a\r\n", ("a", "a", "a", "a", "a\r")), ("X=q\nPW=${X}z", ("${X}z", "qz", "${X}z", "qz", "qz")), ('PW="a$$b"', ('"a$$b"', "a$b", "a$$b", "a$$b", "a12345b")),
    ("PW=$(id)", ("$(id)", "$(id)", "$(id)", "$(id)", RUN)), ('PW="a', ('"a', STOP, '"a', None, STOP)), ("export PW=a", (STOP, "a", "a", "a", "a")), ("PW: a", (STOP, "a", "a", None, RUN)), ("PW", (None,) * 4 + (RUN,)), ("export PW=a `id`", (STOP, "a `id`", "a `id`", "a `id`", RUN)), ("# PW=a", (None,) * 5),
    ("PW=${X", ("${X", STOP, "${X", "${X", RUN)), ("PW=a\nPW=b", ("b",) * 5), ("PW=${X:-d}", ("${X:-d}", "d", "${X:-d}", "d", "d")),
])
def test_five_readers(line, values):
    assert five(line) == values


def found(text):
    return {f.title: f.severity for f in look_env(text).findings}


def test_samples():
    assert found(SAMPLE_CUT) == {"#에서 잘리는 줄": "중간", "$ 뒤를 변수로 바꾸는 줄": "중간", "따옴표까지 값으로 읽는 줄": "낮음"}
    assert found(SAMPLE_QUOTE) == {"어떤 프로그램에는 빈 값으로 들어가는 줄": "높음", "따옴표까지 값으로 읽는 줄": "중간"}
    assert {"bash로 읽으면 명령으로 실행되는 줄", "파일 전체를 읽지 못하고 멈추는 줄", "같은 이름을 두 번 적음", "짧거나 처음 값 그대로인 비밀 값"} <= set(found(SAMPLE_BASH))
    report = as_text(look_env(ENV))
    assert "Node dotenv: 4글자" in report and "wind" not in report


def test_plain_files_are_quiet():
    assert found("# 앱\nPORT=3000\nDB_PASSWORD=9f27c1d0a4e85b36\nHOST=db.example\nDEBUG=false\nURL=https://a.example/b?c=1\n") == {}
    with pytest.raises(ValueError):
        look_env("안녕하세요")


def test_known_by_any_tool():
    for text in (SAMPLE_CUT, SAMPLE_QUOTE, ENV):
        assert tool_for_text(text) == "env_tool"
    assert tool_for_file(".env", ENV.encode()) == tool_for_file(".env.production", ENV.encode()) == tool_for_file("prod.env", ENV.encode()) == "env_tool"
    assert tool_for_text("A=1\nfor i in 1 2; do\n  echo $i\ndone") != "env_tool"


def test_long_input_is_quick():
    began = time.perf_counter()
    for text in ("\n" * 50_000 + "A_KEY=1", "A_KEY='" + "\nB_KEY='a" * 7000, 'A_KEY="' + "\\" * 50_000, "A_KEY=" + "${" * 25_000, "A_KEY=" + "$A_KEY" * 9000, "A_KEY=1" + " " * 55_000 + "#", "\n".join(f"K{i}=a#b" for i in range(6000)), "A_KEY=1\n" + "A_KEY=$A_KEY$A_KEY\n" * 3000, "A_KEY=1\n" + "x " * 25_000, "A=" + "`" * 50_000):
        look_env(text)
    assert time.perf_counter() - began < 12


def test_screen():
    client = create_app(progress_path=None).test_client()
    client.get("/tools/env")
    with client.session_transaction() as kept:
        token = kept["csrf_token"]
    for sample in ("cut", "quote", "bash"):
        assert 'class="finding"' in client.post("/tools/env", data={"csrf_token": token, "sample": sample}).get_data(as_text=True)
    assert 'role="alert"' in client.post("/tools/env", data={"csrf_token": token, "text": "안녕"}).get_data(as_text=True)


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues if i.key == "fallback"]


@pytest.mark.parametrize("lang, code", [
    ("js", 'const s = process.env.JWT_SECRET || "dev-value";'), ("js", 'secret: process.env["SESSION_SECRET"] ?? `keyboard cat`,'), ("python", 'K = os.environ.get("SECRET_KEY", "dev-value")'), ("python", "K = os.getenv('SECRET_KEY') or 'dev-value'"),
    ("ruby", 'K = ENV.fetch("JWT_SECRET") { "dev-value" }'), ("ruby", 'K = ENV["JWT_SECRET"] || "dev-value"'), ("php", "$k = getenv('JWT_SECRET') ?: 'dev-value';"), ("php", "'key' => env('APP_KEY', 'dev-value'),"),
    ("go", 'k := os.Getenv("JWT_SECRET")\nif k == "" {\n\tk = "dev-value"\n}'), ("go", 'k := getEnvOr("JWT_SECRET", "dev-value")'), ("java", '@Value("${app.jwt.secret:dev-value}")\nprivate String s;'), ("java", 'String k = System.getenv().getOrDefault("JWT_SECRET", "dev-value");'),
    ("kotlin", 'val k = System.getenv("JWT_SECRET") ?: "dev-value"'), ("cs", 'var k = builder.Configuration["Jwt:Key"] ?? "dev-value";'), ("rust", 'let k = std::env::var("JWT_SECRET").unwrap_or_else(|_| "dev-value".to_string());'),
])
def test_fallback_values(lang, code):
    assert keys(code, lang) == ["fallback"]


@pytest.mark.parametrize("lang, code", [
    *HELP["fallback"][4].items(), ("js", 'const s = process.env.JWT_SECRET || "";'), ("js", 'const s = process.env.JWT_SECRET_FILE || "/run/x";'), ("js", "const s = process.env.JWT_SECRET || randomBytes(32);"), ("python", 'K = os.environ.get("AWS_SECRET_NAME", "shop")'),
    ("php", "'table' => env('AUTH_PASSWORD_RESET_TOKEN_TABLE', 'password_reset_tokens'),"), ("python", 'P = os.environ.get("PORT", "3000")'), ("js", '// process.env.JWT_SECRET || "a"'),
])
def test_other_defaults(lang, code):
    assert keys(code, lang) == []
