"""같은 값을 서버마다 다르게 읽는 것: 요청 하나를 넣으면 Flask, Express, PHP, Go가 저마다 무엇으로 읽는지 나란히 보여 준다.

어디에도 보내지 않는다. 비밀번호와 토큰은 가리고 보여 주며, 넣은 것은 저장하지 않는다.
"""

import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from flask import render_template, request

from lab.param_rules import express_body, extended, flask, go, php, php_mixed, simple
from lab.pcap_auto import hide
from lab.pcap_base import PASSWORD_FIELD, SEVERITY_ORDER, TOKEN_FIELD, clean
from lab.request_tool import build, read_curl
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_PARTS, MAX_NAMES = 100_000, 300, 20
FIRST = re.compile(r"\s{0,20}(?:GET|POST|PUT|PATCH|DELETE)[ \t]+(\S{1,8000})(?:[ \t]+HTTP/[\d.]{1,3})?[ \t]*\r?(?:\n|\Z)")
BARE = re.compile(r"\??[^\s=&?{}\"]{0,200}=[^\s]{0,8000}")
NONE = object()  # 그 이름의 값이 없음
SAFE_NUMBER = 2 ** 53


@dataclass
class Cell:
    text: str
    kind: str = ""  # 배열, 객체, 없음


@dataclass
class Name:
    name: str
    rows: list  # (프로그램, 주소의 값, 본문의 값, 섞어 읽기)


@dataclass
class Looked:
    names: list
    findings: list
    json_rows: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    has_body: bool = False


def split_request(text):
    """(주소의 값, 본문, 본문의 형식)"""
    text = text.strip("\ufeff\r\n \t")
    if re.match(r"curl(?:\.exe)?\s", text):
        asked = read_curl(text)
        target = next((w for w in re.findall(r"https?://[^\s'\"]+", text)), "")
        return urlsplit(target).query, asked.message.body.decode("utf-8", "replace"), asked.kind
    if m := FIRST.match(text):
        head, _, body = text.replace("\r\n", "\n").partition("\n\n")
        kind = re.search(r"^content-type:[ \t]*(\S{1,100})", head, re.I | re.M)
        build("GET", m[1], [], "")  # 읽을 수 없는 주소면 여기서 알린다
        return m[1].partition("#")[0].partition("?")[2], body.strip("\n"), kind[1].lower() if kind else ""
    if re.match(r"https?://\S{1,8000}\Z", text):
        return text.partition("#")[0].partition("?")[2], "", ""
    if text[:1] in "{[" and text:
        return "", text, "application/json"
    if BARE.fullmatch(text):
        return text.lstrip("?"), "", ""
    raise ValueError("요청 전체나 curl 명령, `a=1&a=2` 같은 값, JSON 가운데 하나를 넣어 주세요.")


def root(name):
    return name.partition("[")[0] or name


def secret(name):
    return bool(PASSWORD_FIELD.search(name) or TOKEN_FIELD.search(name))


def covered(name, value):
    """비밀번호와 토큰은 자리만 남긴다. 열쇠 이름은 공격의 모양이라 보여 준다."""
    if isinstance(value, dict):
        return {clean(hide(str(k)), 100): covered(name if secret(name) else str(k), v) for k, v in list(value.items())[:30]}
    if isinstance(value, list):
        return [covered(name, v) for v in value[:30]]
    if isinstance(value, str):
        return "****" if value and secret(name) else clean(hide(value), 200)
    return "****" if secret(name) and value is not None else value


def cell(name, value, note=""):
    if value is NONE:
        return Cell(note or "값 없음", "없음")
    shown = json.dumps(covered(name, value), ensure_ascii=False)
    kind = "배열" if isinstance(value, list) else "객체" if isinstance(value, dict) else ""
    return Cell(clean(shown, 400), kind)


def first(read, name):
    return read[name][0] if read.get(name) else NONE


def alias(name):
    """PHP가 이 이름을 무엇으로 바꾸는지"""
    keys = list(php(quote(name, safe="[]") + "=1"))
    return keys[0] if keys else ""


def look_names(query, body, looked):
    reads = [{"flask": flask(q), "simple": s, "ext": e, "php": php(q), "go": go(q)} for q, s, e in ((query, simple(query), extended(query)), (body, express_body(body), express_body(body, deep=True)))]
    names = list(dict.fromkeys(root(n) for r in reads for n in r["flask"] if n))
    if len(names) > MAX_NAMES:
        looked.notes.append(f"이름이 많아 앞의 {MAX_NAMES}개만 보았습니다.")
    for name in names[:MAX_NAMES]:
        written = [next((n for n in r["flask"] if root(n) == name and n != name), "") for r in reads]
        other = alias(name)
        rows = []
        for label, key in (("Flask", "flask"), ("Express", "simple"), ("Express (extended)", "ext"), ("PHP", "php"), ("Go net/http", "go")):
            got = [first(r[key], name) if key in ("flask", "go") else r[key].get(other if key == "php" else name, NONE) for r in reads]
            cells = [cell(name, v, f"값 없음 (이름이 `{clean(hide(w), 60)}`)" if w and key in ("flask", "simple", "go") else "") for v, w in zip(got, written)]
            if key == "php" and other != name:
                cells = [Cell(f"{c.text} (`{clean(hide(other), 60)}`로 바뀜)", c.kind) if c.kind != "없음" else c for c in cells]
            url, form = got
            mixed = {"flask": form if url is NONE else url, "php": url if form is NONE else form if url is NONE else php_mixed(url, form), "go": url if form is NONE else form}.get(key)
            rows.append((label, *cells, cell(name, mixed) if mixed is not None else Cell("섞어 읽는 것이 없음", "없음")))
        looked.names.append(Name(clean(hide(name), 100), rows))
        judge(name, reads, looked, alias(name), written)
    judge_parts(query, body, reads, looked)


def line(name, reads, at):
    r = reads[at]
    pick = [("Flask", first(r["flask"], name)), ("Express", r["simple"].get(name, NONE)), ("PHP", r["php"].get(alias(name), NONE)), ("Go", first(r["go"], name))]
    return f"{'본문' if at else '주소'}의 {clean(hide(name), 60)}   " + "   ".join(f"{who} → {cell(name, v).text}" for who, v in pick)


def add(looked, severity, title, proof, why, fix, good=""):
    old = next((f for f in looked.findings if f.title == title), None)
    if old:
        old.proof += [p for p in proof if p not in old.proof and len(old.proof) < 8]
    else:
        looked.findings.append(Finding(severity, title, [clean(p, 500) for p in proof], why, fix, good))


def judge(name, reads, looked, other, written):
    for at, r in enumerate(reads):
        values = r["flask"].get(name, [])
        if len(set(values)) > 1:
            add(looked, HIGH, "서버마다 다른 값을 고름", [line(name, reads, at)],
                "같은 이름이 다른 값으로 두 번 왔습니다. Flask와 Go는 첫 번째를, PHP는 마지막을, Express는 모두를 배열로 줍니다. 앞에서 확인한 값과 뒤에서 쓰는 값이 달라질 수 있습니다.",
                "같은 이름이 두 번 오면 400으로 물리칩니다. 뒤로 넘길 때는 받은 글을 그대로 넘기지 말고, 확인을 마친 값으로 새로 만듭니다.",
                'if len(request.args.getlist("to")) != 1:\n    abort(400)\nrequests.post(PAY, data={"to": to, "amount": amount})  # 확인한 값으로 새로 만든다')
        elif len(values) > 1:
            add(looked, LOW, "같은 이름이 같은 값으로 거듭됨", [line(name, reads, at)], "지금은 어느 것을 골라도 같습니다. 다만 Express에서는 글자가 아니라 배열이 됩니다.", "하나만 받기로 한 값이면 개수를 확인합니다.")
        deep = [(who, v) for who, v in (("Express (extended)", r["ext"].get(name)), ("PHP", r["php"].get(other))) if isinstance(v, (dict, list)) and written[at]]
        if deep:
            orders = any(isinstance(v, dict) and any(str(k).startswith("$") for k in v) for _w, v in deep)
            add(looked, HIGH if orders else MIDDLE, "글자를 기다리는 자리에 객체나 배열이 들어옴", [f"{'본문' if at else '주소'}의 {clean(hide(written[at]), 60)}   " + "   ".join(f"{who} → {cell(name, v).text}" for who, v in deep)],
                "`이름[열쇠]`로 적으면 PHP와 Express의 extended 읽기는 객체나 배열을 만듭니다." + (" `$`로 시작하는 열쇠는 MongoDB의 명령이라, 이 값을 그대로 찾는 조건에 넣으면 비밀번호를 몰라도 맞는 것이 나옵니다." if orders else " `includes`나 길이로 확인하는 코드는 배열에서 다르게 움직입니다."),
                "쓰기 전에 글자인지 확인합니다. Express 5에서는 `extended: false`로 두면 이런 이름도 글자일 뿐입니다.",
                "if (typeof req.body.password !== 'string') return res.sendStatus(400);")
    both = [first(r["flask"], name) for r in reads]
    if NONE not in both and both[0] != both[1]:
        add(looked, MIDDLE, "주소와 본문에 같은 이름이 있음", [f"{clean(hide(name), 60)}   주소 {cell(name, both[0]).text}   본문 {cell(name, both[1]).text}"],
            "섞어 읽는 함수는 어느 쪽을 먼저 보는지가 다릅니다. Flask의 `request.values`는 주소가 이기고, PHP의 `$_REQUEST`(처음 설정)와 Go의 `FormValue`는 본문이 이깁니다.",
            "주소의 값과 본문의 값을 나눠 읽습니다.", 'to = request.form["to"]      # Flask\n$to = $_POST["to"];          // PHP\nto := r.PostFormValue("to")  // Go')
    if other != name:
        clash = any(other in r["flask"] for r in reads)
        add(looked, MIDDLE if clash else LOW, "PHP에서는 이름이 바뀜", [f"{clean(hide(name), 60)}   PHP → {clean(hide(other), 60) or '버림'}"],
            "PHP는 이름의 점과 빈칸을 `_`로 바꾸고 앞의 빈칸을 지웁니다." + (" 그래서 이 요청의 다른 이름과 합쳐져 뒤의 값이 이깁니다." if clash else " 앞의 방화벽이 원래 이름만 막고 있으면 다른 이름으로 지나갑니다."), "앞에서 이름으로 막을 때는 PHP가 바꾼 뒤의 이름도 함께 봅니다. 받기로 한 이름만 통과시키는 편이 쉽습니다.")


def judge_parts(query, body, reads, looked):
    lost = [p for q in (query, body) for p in q.split("&")[:MAX_PARTS] if p and not go(p)]
    if lost:
        shown = [part.partition("=") for part in lost[:5]]
        add(looked, LOW, "Go가 버리는 조각이 있음", [clean(hide(n) + eq + ("****" if secret(n) else hide(v)), 200) for n, eq, v in shown], "Go는 `;`가 들어 있거나 `%` 뒤가 잘못된 조각을 버리고 나머지만 줍니다. `ParseForm`이 돌려주는 오류를 보지 않으면 값이 없는 것과 가릴 수 없습니다. 나머지 셋은 읽습니다.", "`r.ParseForm()`의 오류를 확인하고 400으로 답합니다.", "if err := r.ParseForm(); err != nil {\n    http.Error(w, \"bad request\", http.StatusBadRequest)\n    return\n}")


class Pairs(list):
    """JSON의 객체를 (이름, 값) 그대로"""


def plain(value):
    if isinstance(value, Pairs):
        return {k: plain(v) for k, v in value}
    return [plain(v) for v in value] if isinstance(value, list) else value


def walk(value, depth=0):
    if isinstance(value, Pairs):
        yield value
    if isinstance(value, list) and depth < 60:
        for item in value:
            yield from walk(item[1] if isinstance(value, Pairs) else item, depth + 1)


def look_json(body, looked):
    odd = []
    try:
        top = json.loads(body, object_pairs_hook=Pairs, parse_constant=lambda w: odd.append(w) or w)
    except (ValueError, RecursionError):
        raise ValueError("본문의 JSON을 읽지 못했습니다. 네 프로그램 모두 이런 글은 물리칩니다.") from None
    if odd:
        add(looked, MIDDLE, "표준에 없는 수", odd[:5], "`NaN`과 `Infinity`는 JSON이 아니지만 파이썬은 읽습니다. `NaN`은 무엇과 견주어도 거짓이라 `if amount > limit`를 지나갑니다. Express와 Go는 오류를 내고, PHP는 `null`을 줍니다.", "수를 받은 뒤 범위 안에 드는지 확인합니다. 넘는지가 아니라 드는지를 봅니다.", "if not 0 < amount <= LIMIT:\n    abort(400)")
    for pairs in walk(top):
        by_name, by_fold = {}, {}
        for name, value in pairs:
            by_name.setdefault(name, []).append(plain(value))
            by_fold.setdefault(name.lower(), []).append((name, plain(value)))
        for name, values in by_name.items():
            if len(values) > 1:
                add(looked, MIDDLE, "JSON에 같은 이름이 두 번 있음", [f"{clean(hide(name), 60)}   " + ", ".join(cell(name, v).text for v in values[:5])],
                    "네 프로그램은 모두 마지막 값을 줍니다. 그러나 표준은 어느 것을 고를지 정하지 않아, 첫 번째를 고르는 읽기나 글자로 살펴보는 방화벽과 어긋날 수 있습니다.", "앞에서 살펴본 JSON을 그대로 넘기지 말고, 읽은 값을 다시 적어 넘깁니다.")
            if any(isinstance(v, int) and not isinstance(v, bool) and abs(v) > SAFE_NUMBER for v in values):
                add(looked, MIDDLE, "Express에서 달라지는 큰 수", [f"{clean(hide(name), 60)}   {cell(name, values[-1]).text}" + ("" if secret(name) else f"   Express → {int(float(values[-1])) if abs(values[-1]) < 10 ** 300 else 'Infinity'}")] if isinstance(values[-1], int) else [clean(name, 60)],
                    "자바스크립트의 수는 9,007,199,254,740,992를 넘으면 가까운 다른 수가 됩니다. Go도 `any`로 받으면 같습니다. 번호라면 남의 것을 가리킬 수 있습니다.", "긴 번호는 글자로 주고받습니다.", '{"orderId": "9007199254740993"}')
            if name == "__proto__":
                add(looked, MIDDLE, "`__proto__`라는 이름", ["__proto__"], "Express는 이것을 보통 이름처럼 담아 줍니다. 깊이 합치는 함수에 넣으면 모든 객체가 함께 바뀝니다.", "받기로 한 이름만 골라 씁니다.")
            if any(isinstance(v, dict) and any(k.startswith("$") for k in v) for v in values):
                add(looked, HIGH, "글자를 기다리는 자리에 객체나 배열이 들어옴", [f"{clean(hide(name), 60)}   {cell(name, values[-1]).text}"], "`$`로 시작하는 열쇠는 MongoDB의 명령입니다. 이 값을 그대로 찾는 조건에 넣으면 비밀번호를 몰라도 맞는 것이 나옵니다.", "쓰기 전에 글자인지 확인합니다.", "if (typeof req.body.password !== 'string') return res.sendStatus(400);")
        for same in by_fold.values():
            spelled = list(dict.fromkeys(n for n, _v in same))
            if len(spelled) > 1:
                add(looked, HIGH, "대소문자만 다른 이름을 Go가 합침", ["   ".join(f"{clean(hide(n), 60)}: {cell(n, v).text}" for n, v in same[:5]) + f"   Go의 구조체 → {cell(same[-1][0], same[-1][1]).text}"],
                    "Go는 JSON을 구조체에 담을 때 이름의 대소문자를 가리지 않고, 뒤에 온 것을 남깁니다. 앞의 프로그램은 둘을 다른 이름으로 보므로 하나만 확인합니다.", "앞에서는 모르는 이름이 있으면 물리치고, 확인한 값으로 JSON을 새로 만들어 넘깁니다.", 'if set(data) != {"to", "role"}:\n    abort(400)')
    if isinstance(top, Pairs):
        last = {}
        for name, value in top:
            last[name.lower()] = value
        for name, value in list(plain(top).items())[:MAX_NAMES]:
            big = isinstance(value, int) and not isinstance(value, bool) and SAFE_NUMBER < abs(value) < 10 ** 300
            js = cell(name, int(float(value)) if big else value)
            looked.json_rows.append((clean(hide(name), 100), cell(name, value), Cell("400으로 물리침", "없음") if odd else js, Cell("null (읽지 못함)", "없음") if odd else cell(name, value), Cell("오류", "없음") if odd else cell(name, plain(last[name.lower()]))))
        looked.notes.append("Go는 구조체에 이 이름의 칸이 있을 때를 적었습니다. 칸의 자료형이 다르면 오류를 냅니다.")


def look_params(text):
    if len(text) > MAX_TEXT:
        raise ValueError("글이 너무 깁니다. 요청 하나만 넣어 주세요.")
    query, body, kind = split_request(text)
    looked = Looked([], [])
    as_json = "json" in kind or not kind and body[:1] in ("{", "[")
    if "multipart/" in kind:
        looked.notes.append("파일이 든 본문(multipart)은 읽지 않고 주소의 값만 보았습니다.")
        body = ""
    # 주소와 폼에는 아스키가 아닌 글자가 올 수 없으므로 브라우저처럼 바꾼다
    query, form = (quote("&".join(q.split("&")[:MAX_PARTS]), safe="%/?&=+;:@!$'()*,[]~\"<>{}|\\^` ") for q in (query, "" if as_json else body))
    looked.has_body = bool(form)
    if query or form:
        look_names(query, form, looked)
    if as_json and body:
        look_json(body, looked)
    if not looked.names and not looked.json_rows and not looked.findings:
        raise ValueError("이 요청에는 견줄 값이 없습니다. 주소의 `?` 뒤나 본문에 값이 있어야 합니다.")
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def is_params(text):
    """같은 이름이 다른 값으로 거듭된 요청이나, 이름의 대소문자만 다른 JSON을 담은 요청"""
    if not FIRST.match(text[:9000]) or len(text) > MAX_TEXT:
        return False
    try:
        looked = look_params(text)
    except ValueError:
        return False
    return any(f.title in ("서버마다 다른 값을 고름", "대소문자만 다른 이름을 Go가 합침", "주소와 본문에 같은 이름이 있음") for f in looked.findings)


SAMPLE = """\
POST /transfer?from=alice HTTP/1.1
Host: bank.example
Content-Type: application/x-www-form-urlencoded

to=alice-savings&to=mallory&amount=1000&memo[]=hi&from=bob
"""


def register(app):
    @app.route("/tools/params", methods=["GET", "POST"])
    def param_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_params(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("param_tool.html", looked=looked, error=error, text=text)
