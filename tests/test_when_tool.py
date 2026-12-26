"""날짜와 시각을 언어마다 다르게 읽는 규칙과 살펴보기. 기대값은 진짜 Node.js, PHP 8.3, Ruby 3.3, Python 3.13, Go 1.27, Java에서 본 것이다."""

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study89 import CODE, TIMES
from lab.code_base import HELP
from lab.code_check import check_code
from lab.when_rules import Unknown, read
from lab.when_tool import SAMPLE, STRICT, look_when, shown

SEOUL = 540


def told(text, here=0):
    return " ".join(f"{lang}={shown(at)[2:]}" for lang, at in read(text, here).items() if at is not None)


@pytest.mark.parametrize("text, here, who", [
    ("2028-11-20", SEOUL, "js=28-11-20 00:00:00 php=28-11-19 15:00:00 ruby=28-11-19 15:00:00 python=28-11-19 15:00:00"),
    ("2028-11-20T00:00", SEOUL, "js=28-11-19 15:00:00 php=28-11-19 15:00:00 ruby=28-11-19 15:00:00 python=28-11-19 15:00:00"),
    ("2028/11/20", SEOUL, "js=28-11-19 15:00:00 php=28-11-19 15:00:00 ruby=28-11-19 15:00:00"),
    ("2028-04-31", 0, "js=28-05-01 00:00:00 php=28-05-01 00:00:00 ruby=28-05-01 00:00:00"),
    ("2028-11-20T24:00:00Z", 0, "js=28-11-21 00:00:00 php=28-11-21 00:00:00 ruby=28-11-21 00:00:00 java=28-11-21 00:00:00"),
    ("2028-11-20T23:59:60Z", 0, "php=28-11-21 00:00:00 ruby=28-11-21 00:00:00 java=28-11-20 23:59:59"),
    ("2028-11-20T09:30:00.123+09:00", 0, "js=28-11-20 00:30:00.123 php=28-11-20 00:30:00 ruby=28-11-20 00:30:00.123 python=28-11-20 00:30:00.123 go=28-11-20 00:30:00.123 java=28-11-20 00:30:00.123"),
    ("2028-11-20T09:30:00+0900", 0, "js=28-11-20 00:30:00 php=28-11-20 00:30:00 ruby=28-11-20 00:30:00 python=28-11-20 00:30:00"),
    ("11/12/2028", 0, "js=28-11-12 00:00:00 php=28-11-12 00:00:00 ruby=28-12-11 00:00:00"),
    ("11-12-2028", 0, "js=28-11-12 00:00:00 php=28-12-11 00:00:00 ruby=28-12-11 00:00:00"),
    ("02-13-1999 24:00+00:00", 0, "js=99-02-14 00:00:00"), ("11-00-1999 18:59:00-23:59", 0, "php=98-12-12 18:58:00"),
    ("01-13-1999 09:30:00.123+14:00", 0, "js=99-01-12 19:30:00.123 ruby=99-12-31 19:30:00.123"), ("2028-13-01", 0, ""),
])
def test_when_each_reads(text, here, who):
    assert told(text, here) == who


def test_unknown_shapes():
    for text in ("", "tomorrow", "2028", "20281120", "2028-1-5", "1989-01-01", "9999-12-31", "2028-11-20T9:30", "2028-11-20T00:00+24:00", "２028-11-20", "2028-11-20\n"):
        with pytest.raises(Unknown):
            read(text)


def titles(text):
    return {f.title: f.severity for f in look_when(text).findings}


def test_findings():
    assert {"달과 날을 바꿔 읽음", "초와 밀리초를 섞으면 확인이 뜻을 잃음", "없는 날짜를 다음 달로 넘김", "시간대가 없어 서버마다 다른 순간", "날짜만 적으면 자바스크립트만 UTC로 읽음"} <= set(titles(SAMPLE))
    assert titles("2028-11-20T00:00:00Z") == {} and titles("2028-13-01T00:00:00Z") == {"읽지 못했을 때를 따로 다루어야 함": "높음"} and "달과 날을 바꿔 읽음" not in titles("11/11/2028")
    assert "날짜만 적으면 자바스크립트만 UTC로 읽음" not in titles("2028-11-20T00:00") and titles("2028-11-20T24:00:00Z")["24시나 60초를 다음 날로 넘김"] == "낮음"
    looked = look_when("1859155200\n1859155200000\nsoon")
    assert looked.counts[0][1:] == ("2028-11-30 00:00:00", "1970-01-22 12:25:55.200") and looked.counts[1][1:] == ("약 60,884년", "2028-11-30 00:00:00") and looked.unknown[0][0] == "soon"
    for text in ("", "\n\n", "\n".join(f"2028-11-{d}" for d in range(10, 20))):
        with pytest.raises(ValueError):
            look_when(text)


def test_page_and_routing():
    client = create_app(progress_path=None).test_client()
    assert client.get("/tools/when").status_code == 200
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    page = client.post("/tools/when", data={"csrf_token": "t", "sample": "1"}).get_data(as_text=True)
    assert "sev-높음" in page and "읽지 못함" in page and "서울 서버에서" in page and all(who in page for who, _code in STRICT)
    assert tool_for_text(SAMPLE) == tool_for_text(TIMES) == tool_for_file("a.txt", SAMPLE.encode()) == "when_tool"
    assert tool_for_text("1859155200") != "when_tool" and tool_for_text("2028-11-20 회의") != "when_tool"


def keys(code, lang):
    return [i.key for i in check_code(code, lang=lang).issues]


MILLIS = {
    "js": "const t = jwt.sign({ sub: id, exp: Date.now() + 900000 }, key);\n", "python": 'payload = {"sub": uid, "exp": int(time.time() * 1000) + 900000}\n', "php": "<?php\n$payload = ['sub' => $id, 'exp' => (int) (microtime(true) * 1000) + 900000];\n",
    "java": 'String t = Jwts.builder().claim("exp", System.currentTimeMillis() + 900000).signWith(key).compact();\n', "kotlin": 'val claims = Jwts.claims()\nclaims.put("exp", Instant.now().toEpochMilli() + 900000)\n',
    "go": 'claims := jwt.MapClaims{"sub": id, "exp": time.Now().Add(time.Hour).UnixMilli()}\n', "ruby": "payload = { sub: id, exp: (Time.now.to_f * 1000).to_i + 900_000 }\n",
}


@pytest.mark.parametrize("lang", MILLIS)
def test_exp_in_millis(lang):
    assert keys(MILLIS[lang], lang).count("expmillis") == 1 and "expmillis" not in keys(HELP["expmillis"][4][lang], lang)


def test_exp_that_is_fine():
    assert keys(CODE, "js").count("expmillis") == 1
    for code in ("const payload = { exp: Math.floor(Date.now() / 1000) + 900 };\n", "cache.set(key, { value, exp: Date.now() + 1000 });\n", "// jwt payload: { exp: Date.now() }\n"):
        assert "expmillis" not in keys(code, "js")
    assert "expmillis" not in keys('jwt.New()\nevent := Event{\n\tExpiresAt: time.Now().Add(ttl).UnixMilli(),\n}\n', "go") and "expmillis" in keys("c := jwt.StandardClaims{\n\tExpiresAt: time.Now().Add(ttl).UnixMilli(),\n}\n", "go")


def test_date_from_a_request():
    for code in ("if (new Date(req.body.until) < new Date()) return res.sendStatus(410);\n", "const until = new Date(req.query.until).getTime();\nif (Date.now() > until) {\n  return res.sendStatus(410);\n}\n"):
        assert keys(code, "js").count("nodatecheck") == 1
    for code in (HELP["nodatecheck"][4]["js"], "const until = new Date(row.until);\nif (until < new Date()) return res.sendStatus(410);\n", "const day = new Date(req.query.day);\nif (!(Date.now() < day)) return res.sendStatus(410);\n"):
        assert "nodatecheck" not in keys(code, "js")


def test_utc_read_again():
    assert keys("now = datetime.utcnow().timestamp()\n", "python") == ["utcstamp"] == keys("now = time.mktime(time.gmtime())\n", "python")
    assert keys("t = (datetime.utcnow() + timedelta(hours=1)).timestamp()\n", "python") == ["utcstamp"]
    for code in ("now = datetime.now().timestamp()\n", "now = arrow.utcnow().timestamp()\n", HELP["utcstamp"][4]["python"], "now = calendar.timegm(time.gmtime())\n"):
        assert "utcstamp" not in keys(code, "python")
