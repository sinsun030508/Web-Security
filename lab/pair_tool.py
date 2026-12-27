"""앞뒤 서버 짝 맞추기: 앞에 놓인 프로그램과 뒤에 놓인 프로그램을 고르면, 같은 글을 다르게 읽는 예를 주제마다 보여 준다.

예의 답은 적어 두지 않고 다른 도구의 규칙을 그때마다 불러 셈한다. 규칙이 없는 짝은 없다고 말한다.
"""

import json
import math
from dataclasses import dataclass, field

from flask import render_template, request

from lab import address_rules, cookieread_rules, csv_rules, framing_rules, json_rules, length_rules, param_rules, when_rules, yaml_rules
from lab.json_tool import shown as json_shown
from lab.number_rules import BAD, go_atoi, js_number, php_int, python_int
from lab.route_rules import APPS, MOVED, OPEN, apache_sees, nginx_sees, under
from lab.search import TOOLS
from lab.when_tool import shown as when_shown

PROGRAMS = {
    "nginx": "nginx", "apache": "Apache httpd", "flask": "Flask", "django": "Django", "express": "Express", "php": "PHP", "go": "Go net/http", "java": "자바 (Tomcat)", "rack": "루비 (Rack, Rails)",
}
REFUSED, NOTHING = "거절", "없음"
THERE, ELSEWHERE = "/admin이 맞음", "/admin이 아님"
HEAD, END = "POST /a HTTP/1.1\r\nHost: x\r\n", "GET /b HTTP/1.1\r\nHost: x\r\n\r\n"


def brief(value):
    return json.dumps(value, ensure_ascii=False)


# ---- 주제마다 한 프로그램이 읽은 것을 글자로 ----

def path_seen(program, path):
    if program in ("nginx", "apache"):
        seen = (nginx_sees if program == "nginx" else apache_sees)(path)
        if not isinstance(seen, str):
            return REFUSED
        return THERE if under("/admin", seen) else ELSEWHERE
    how, _where = APPS[program][1]("/admin", path)
    return THERE if how == OPEN else "/admin 주소로 다시 오게 함" if how == MOVED else ELSEWHERE


def request_seen(program, text):
    server = {"express": "node", "flask": "gunicorn", "django": "gunicorn", "java": "tomcat"}.get(program, program)
    found, end = framing_rules.split(server, text.encode())
    if not found:
        return REFUSED if end == REFUSED else "더 오기를 기다림"
    return f"요청 {len(found)}개: " + ", ".join(f"{path.decode()}(본문 {len(body)}바이트)" for _m, path, body, _at in found) + (", 그 뒤로 연결을 닫음" if end == "닫음" else "")


def param_seen(program, query):
    if program in ("flask", "django", "go"):
        rows = (param_rules.go if program == "go" else param_rules.flask)(query).get("to")
        return brief(rows[-1 if program == "django" else 0]) if rows else NOTHING
    found = (param_rules.php if program == "php" else param_rules.simple)(query)
    return brief(found["to"]) if "to" in found else NOTHING


def cookie_seen(program, header):
    program = {"java": "tomcat"}.get(program, program)
    found = cookieread_rules.pick(program, cookieread_rules.read(program, header.encode()))
    return brief(found["id"]) if "id" in found else NOTHING


def language(program, **others):
    return {"flask": "py", "django": "py", "rack": "rb", **others}.get(program, program)


def json_seen(program, text):
    try:
        value = json_rules.read(language(program, express="js", java="ja"), text)
    except json_rules.Refused:
        return REFUSED
    return ", ".join(f"{k} = {json_shown(v)}" for k, v in value.items())


def yaml_seen(program, text):
    kind, value = yaml_rules.read(text)[language(program, express="jsy", go="go3")]
    names = {"bool": "참거짓", "int": "수", "float": "수", "str": "글자", "date": "날짜", "null": "빈 값"}
    return f"{names.get(kind, kind)} {value.removesuffix('.0') if kind == 'float' else value}"


def csv_seen(program, text):
    try:
        rows = csv_rules.read(language(program, express="pp", java="cc"), text)
    except csv_rules.Refused:
        return REFUSED
    return " / ".join(brief(row) for row in rows)


def number_seen(program, text):
    value = {"express": js_number, "php": php_int, "go": go_atoi}.get(program, python_int)(text)
    if value == BAD:
        return REFUSED
    return "NaN" if math.isnan(value) else str(int(value))


def length_seen(program, text):
    return str(length_rules.count(text)[{"express": "unit", "java": "unit", "php": "byte", "go": "byte"}.get(program, "code")])


def when_seen(program, text):
    at = when_rules.read(text, 540)[{"flask": "python", "django": "python", "express": "js", "rack": "ruby"}.get(program, program)]
    return REFUSED if at is None else f"{when_shown(at)} (UTC)"


def address_seen(program, text):
    return ", ".join(address_rules.read(language(program, express="nm"), text)) or REFUSED


APPS_ALL = ("flask", "django", "express", "php", "go", "java", "rack")


@dataclass
class Topic:
    title: str
    tool: str
    asks: str  # 무엇을 물었는지
    who: tuple
    read: object
    inputs: tuple
    harm: str
    fix: str


TOPICS = [
    Topic("요청이 끝나는 자리", "framing_tool", "이어서 온 글을 요청 몇 개로 끊는지", ("nginx", "apache", "flask", "django", "express", "go", "java"), request_seen, (
        HEAD + "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + END, HEAD + "Content-Length: 0\r\nContent-Length: 0\r\n\r\n" + END, HEAD + "Transfer-Encoding: chunked\n\n0\r\n\r\n" + END,
        HEAD + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n" + END, HEAD + "Transfer-Encoding: chunked\r\n\r\n1 \r\nx\r\n0\r\n\r\n" + END, "POST /a HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        "앞에서는 본문이던 글이 뒤에서는 새 요청이 됩니다.", "길이를 헷갈리게 적은 요청은 앞에서 400으로 답하고 연결을 닫습니다. 읽어 낸 요청을 새로 적어 넘깁니다. Flask와 Django는 gunicorn이 요청을 읽는 것으로 보았습니다."),
    Topic("주소의 경로", "route_tool", "`/admin`의 규칙이나 화면에 맞는지", ("nginx", "apache", "flask", "express", "go"), path_seen, ("/ADMIN", "/admin/", "/%61dmin", "/x/../admin", "//admin", "/x/%2e%2e/admin", "/admin%2f", "/%2fadmin"),
        "앞에서 `/admin`을 막아도 뒤에서는 그 화면이 열립니다.", "권한은 화면을 여는 뒤의 프로그램이 확인합니다. 앞의 규칙은 한 겹 더하는 것으로만 씁니다."),
    Topic("주소와 폼의 값", "param_tool", "`to`의 값", ("flask", "django", "express", "php", "go"), param_seen, ("to=kim&to=lee", "to[]=kim", "to[a]=kim", "to=kim;x", "to=%zz", "to"), "앞에서 확인한 값과 뒤에서 쓰는 값이 달라집니다.", "같은 이름이 두 번 오면 거절하고, 확인한 값으로 요청을 새로 만들어 넘깁니다."),
    Topic("쿠키", "cookieread_tool", "`id` 쿠키의 값", APPS_ALL, cookie_seen, ("id=1; id=2", 'a="x; id=9; b="', "id=%41", 'id="1"', 'id=j:{"a":1}', "id=1,2", "\u2000id=1", "id[]=1"), "앞에서 확인한 사람과 뒤에서 일을 해 주는 사람이 달라집니다.", "받은 `Cookie` 줄을 그대로 넘기지 않습니다. 확인한 사람은 서명한 값으로 넘깁니다."),
    Topic("JSON", "json_tool", "읽은 값", APPS_ALL, json_seen, ('{"id":9007199254740993}', '{"n":1e400}', '{"n":NaN}', '{"s":"\\ud800"}', '{"a":1} x', '/* x */{"a":1}'), "번호가 다른 번호로 바뀌거나, 한쪽만 받아들인 글이 뒤에 남습니다.", "큰 번호는 글자로 주고받습니다. 모양을 정해 두고 확인한 뒤, 읽어 낸 값으로 JSON을 새로 적어 넘깁니다."),
    Topic("글자를 수로", "number_tool", "수로 바꾼 값", ("flask", "django", "express", "php", "go"), number_seen, ("1e3", "0x10", "7abc", "", " 7", "1_000", "１２", "9223372036854775808"), "한도 안이라고 확인한 값이 쓰는 곳에서는 다른 수가 됩니다.", "숫자만 있는지 먼저 보고, 한 번 읽은 수를 끝까지 씁니다."),
    Topic("날짜", "when_tool", "읽은 때 (서버의 시간대는 한국)", ("flask", "django", "express", "php", "go", "java", "rack"), when_seen, ("2029-01-02", "01/02/2029", "2029-02-30", "2029-01-02 03:04", "2029-01-02T03:04:05Z"), "끝나는 날이 아홉 시간이나 한 달까지 어긋납니다.", "시간대까지 적은 한 가지 모양(`2029-01-02T03:04:05Z`)만 받습니다."),
    Topic("글의 길이", "length_tool", "길이", APPS_ALL, length_seen, ("한글", "😀", "e\u0301"), "앞에서 맞다고 한 길이가 뒤에서는 넘쳐 잘립니다.", "무엇으로 세는지 정해 두 쪽을 맞추고, 넘치면 자르지 말고 거절합니다."),
    Topic("메일 주소", "address_tool", "편지가 가는 주소", ("flask", "django", "express", "php", "go", "rack"), address_seen, ("a@shop.example,b@evil.example", '"a@shop.example" <b@evil.example>', "a(x)@shop.example", '"a b"@shop.example', "a@b@shop.example"), "확인한 주소와 다른 곳으로 편지가 갑니다.", "글자의 끝을 보지 말고, 읽어 낸 주소 하나를 저장해 그것으로만 보냅니다."),
    Topic("YAML", "yaml_tool", "값의 종류와 값", ("flask", "django", "express", "php", "go", "rack"), yaml_seen, ("no", "0123", "12:30", "1e3", "1_000", "2029-01-02"), "끄려고 적은 `no`가 다른 쪽에서는 켜짐으로 읽힙니다.", "`true`와 `false`만 쓰고, 글자로 읽힐 값은 따옴표로 감쌉니다."),
    Topic("CSV", "csv_tool", "나눈 칸", APPS_ALL, csv_seen, ('a,b"c', '"a"b,c', 'a, "b,c"', "a\rb", '"a\\"b",c'), "사람이 확인한 칸과 처리하는 칸이 달라집니다.", "만드는 쪽은 모든 칸을 따옴표로 감싸고, 읽는 쪽은 칸의 수가 다르면 그 파일을 거절합니다."),
]
ALSO = ("same_tool", "anchor_tool", "join_tool", "zip_tool", "html_tool", "filename_tool", "mime_tool")  # 짝으로 견주지 않지만 함께 볼 도구


@dataclass
class Looked:
    parts: list = field(default_factory=list)  # (주제, [(넣은 글, 앞, 뒤, 앞에서 막힘)], 같은 예의 수)
    same: list = field(default_factory=list)
    unknown: list = field(default_factory=list)


def visible(text):
    marks = {"\r": "\\r", "\n": "\\n", "\u2000": "\\u2000", "\u0301": "\\u0301"}
    return "".join(marks.get(c, c) for c in text).replace("\\r\\n", "\\r\\n\n").rstrip("\n") or "(빈 글자)"


def look_pair(front, back):
    looked = Looked()
    for topic in TOPICS:
        if front not in topic.who or back not in topic.who:
            looked.unknown.append(topic)
            continue
        rows = [(visible(text), topic.read(front, text), topic.read(back, text)) for text in topic.inputs]
        split = [(text, a, b, a == REFUSED) for text, a, b in rows if a != b]
        if split:
            looked.parts.append((topic, sorted(split, key=lambda r: (r[3], r[2] in (REFUSED, ELSEWHERE))), len(rows) - len(split)))
        else:
            looked.same.append(topic)
    return looked


def register(app):
    about = {name: (title, words) for title, name, words, *_rest in TOOLS}

    @app.route("/tools/pair")
    def pair_tool():
        front, back = request.args.get("front", ""), request.args.get("back", "")
        looked = look_pair(front, back) if front in PROGRAMS and back in PROGRAMS else None
        error = "목록에 있는 프로그램을 골라 주세요." if (front or back) and looked is None else None
        tools = [(name, *about[name]) for name in dict.fromkeys([*(t.tool for t in TOPICS), *ALSO])]
        return render_template("pair_tool.html", looked=looked, error=error, front=front, back=back, programs=PROGRAMS, tools=tools)
