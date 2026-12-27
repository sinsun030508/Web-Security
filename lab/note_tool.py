"""남에게 보내거나 저장소에 올릴 노트북(.ipynb)과 Postman 모음 살펴보기.

값은 결과에 담지 않고 이름과 자리만 보여 준다. 올린 파일도, 가린 파일도 저장하지 않는다. 셀을 실행하거나 요청을 보내지 않는다.
"""

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import Response, render_template, request

from lab.har_clean import KINDS
from lab.har_tool import PEOPLE, SHOW, made_jwt, when
from lab.key_tool import letters
from lab.note_clean import CELL, clean_note
from lab.pcap_base import SEVERITY_ORDER
from lab.pdf_tool import safe
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
NAMES = {"notebook": "주피터 노트북", "collection": "Postman 모음", "environment": "Postman 환경"}
UNIT = {"notebook": "셀", "collection": "요청", "environment": "변수"}
ENV_DUMP = re.compile(r"environ\(\{|(?:^[A-Z_][A-Z0-9_]{1,60}=[^\n]{0,4000}\n){8}|\{'(?:PATH|HOME|SHELL|HOSTNAME)': '[^\n]{0,20000}'(?:PATH|HOME|SHELL|HOSTNAME)': ", re.M)
PERSON_HEAD = re.compile(r"(?i)^(?:이름|성명|성함|전화(?:번호)?|연락처|휴대(?:폰|전화)|주소|생년월일|생일|학번|사번|주민(?:등록)?번호|e-?mail|이메일|phone(?:_?number)?|mobile|address|birth(?:_?da(?:y|te))?|full_?name|first_?name|last_?name|ssn)$")


@dataclass
class Looked:
    kind: str
    facts: list
    findings: list
    rows: list  # (종류, 이름, 어디, 몇 번째, 언제까지)
    notes: list = field(default_factory=list)


def is_note(text) -> bool:
    if not isinstance(text, str) or not re.match(r"\ufeff?\s{0,20}\{", text):
        return False
    return '"nbformat"' in text and ('"cells"' in text or '"worksheets"' in text) or ("getpostman.com/json/collection" in text or '"_postman_id"' in text) and '"item"' in text or '"_postman_variable_scope"' in text and '"values"' in text


def is_note_file(data) -> bool:
    return isinstance(data, bytes) and data[:200].lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"{") and any(w in data for w in (b'"nbformat"', b"getpostman.com/json/collection", b'"_postman_id"', b'"_postman_variable_scope"')) and is_note(data.decode("utf-8", "replace"))


def glued(value) -> str:
    return "".join(v for v in value if isinstance(v, str)) if isinstance(value, list) else value if isinstance(value, str) else ""


def cells_of(book):
    rows = book.get("cells")
    if not isinstance(rows, list):
        rows = [c for sheet in book.get("worksheets") or [] if isinstance(sheet, dict) for c in sheet.get("cells") or []]
    return [(no, c) for no, c in enumerate(rows, 1) if isinstance(c, dict)]


def outputs_of(cell):
    """(종류, 글)"""
    for out in cell.get("outputs") or []:
        if isinstance(out, dict):
            data = out.get("data") if isinstance(out.get("data"), dict) else {k: v for k, v in out.items() if k in ("html", "png", "jpeg")}
            yield "text/plain", glued(out.get("text"))
            for mime, value in data.items():
                yield mime, glued(value)


def look_note(text, now=None) -> Looked:
    now = now or datetime.now(timezone.utc).timestamp()
    if not text.strip():
        raise ValueError("노트북이나 Postman 파일을 고르거나 내용을 붙여 넣어 주세요.")
    _done, work, kind, node = clean_note(text)
    groups = defaultdict(list)
    for hit in work.hits:
        groups[hit.tag].append(hit)
    firsts, out, taken, unit = [got[0] for got in groups.values()], [], set(), UNIT[kind]

    def add(severity, title, test, why, fix):
        got = [h for h in firsts if h.tag not in taken and test(h)]
        if got:
            taken.update(h.tag for h in got)
            rows = list(dict.fromkeys(f"{h.entry}번째 {unit}  {h.place}  {h.name}" if h.entry else f"{h.place}  {h.name}" for h in got))
            out.append(Finding(severity, title, [safe(r, 200) for r in rows[:SHOW]] + ([f"밖에 {len(rows) - SHOW}개"] if len(rows) > SHOW else []), why, fix))

    def only(hit, *places):
        return all(h.place in places for h in groups[hit.tag])

    def secret(hit):
        return hit.kind not in PEOPLE and not over(hit)

    def over(hit):
        return 0 < hit.extra.get("until", 0) < now

    notes, facts = [], [("파일", NAMES[kind])]
    if kind == "notebook":
        add(HIGH, "코드에는 없는데 출력에 남은 비밀 값", lambda h: secret(h) and only(h, "출력", "오류 메시지"), "노트북은 실행한 결과를 **파일 안에 함께 저장**합니다. 비밀번호를 환경 변수로 옮겼어도, 한 번 찍어 본 출력이나 오류 메시지에는 값이 그대로 있습니다. 코드만 훑어보면 놓칩니다.",
            "이미 올리거나 보냈다면 그 값을 새로 만들고 옛것을 끕니다. 보내기 전에는 출력을 지운 파일을 만듭니다.")
        add(HIGH, "셀에 그대로 적은 비밀 값", secret, "코드를 읽을 수 있는 사람은 모두 씁니다. 셀을 지워도 저장소의 옛 커밋에는 남습니다.", "값을 새로 만들고 옛것을 끕니다. 노트북에서는 환경 변수, `getpass()`, 코랩의 보안 비밀로 읽습니다.")
        dumped = [no for no, c in cells_of(node) if any(ENV_DUMP.search(v[:300_000]) for _k, v in outputs_of(c))]
        if dumped:
            out.append(Finding(HIGH if any(f.severity == HIGH for f in out) else MIDDLE, "환경 변수를 통째로 찍은 출력", [f"{no}번째 셀" for no in dumped[:SHOW]], "환경 변수에는 데이터베이스 비밀번호와 클라우드의 열쇠를 넣어 둡니다. 이름이 평범한 비밀 값은 이 도구도 알아보지 못합니다.", "이 출력은 가리지 말고 통째로 지웁니다."))
        tables = []
        for no, c in cells_of(node):
            for mime, value in outputs_of(c):
                if mime in ("text/html", "html") and "<t" in value:
                    heads = [m[3].strip() for m in CELL.finditer(value[:20_000]) if m[2] == "th"]
                    named = [safe(h, 30) for h in dict.fromkeys(heads) if PERSON_HEAD.match(h)]
                    if named:
                        tables.append(f"{no}번째 셀  {value.count('<tr') - 1:,}줄  {', '.join(named[:6])}")
        if tables:
            out.append(Finding(MIDDLE, "사람의 정보로 보이는 표가 출력에 있음", tables[:SHOW], "표를 한 번 띄워 보기만 해도 그 줄들이 파일에 저장됩니다. 자료 파일을 따로 빼고 노트북만 보내도, 화면에 보였던 사람들은 함께 나갑니다. 이름과 집 주소는 이 도구가 가리지 못합니다.", "출력을 지운 파일을 보내고, 보여 줄 표가 필요하면 지어낸 자료로 다시 만듭니다."))
    else:
        add(HIGH, "변수와 스크립트에 든 비밀 값", lambda h: secret(h) and h.place in ("환경 변수", "변수", "스크립트"), "화면에서 점으로 가려 주는 '비밀' 칸도 내보낸 파일에는 글자 그대로 적힙니다. 환경 파일은 보통 모든 서버의 열쇠가 한데 모인 파일입니다.",
            "값을 새로 만들고 옛것을 끕니다. 나눌 때는 값을 비운 파일을 보내고, 각자 자기 것을 넣게 합니다.")
        add(HIGH, "저장해 둔 예제 응답에 남은 비밀 값", lambda h: secret(h) and only(h, "저장한 예제"), "'예제로 저장'을 누르면 그때 받은 응답과 보낸 요청이 헤더까지 모음 안에 저장됩니다. 요청의 토큰을 변수로 바꾼 뒤에도 예제에는 옛 값이 그대로 있습니다.", "값을 끄고, 예제를 지우거나 가린 것으로 바꿉니다.")
        add(HIGH, "요청에 그대로 적은 비밀 값", secret, "모음을 받은 사람은 누구나 이 값으로 요청을 보냅니다. 모음을 공개된 작업 공간에 두면 검색에도 나옵니다.", "값을 새로 만들고 옛것을 끕니다. 요청에는 `{{token}}`처럼 변수의 이름만 적고, 값은 내보내지 않는 자리에 둡니다.")
    add(LOW, "기한이 끝난 토큰", over, "안에 적힌 기한이 지났습니다. 바로 쓰이지는 않지만 이메일이나 회원 번호가 들어 있을 때가 많습니다.", "가린 파일을 보내면 충분합니다.")
    add(MIDDLE, "메일 주소나 전화번호가 들어 있음", lambda h: h.kind in PEOPLE, "값의 모양으로 찾은 것입니다. 지어낸 예제인지 진짜 사람의 것인지는 모양만으로 알 수 없습니다.", "진짜 사람의 것이라면 가린 파일을 보냅니다.")
    if work.dirs:
        rows = list(dict.fromkeys(f"{no}번째 {unit}  {place}  {name}" for name, no, place in work.dirs))
        out.append(Finding(LOW, "내 컴퓨터의 폴더 이름이 들어 있음", [safe(r, 160) for r in rows[:SHOW]] + ([f"밖에 {len(rows) - SHOW}곳"] if len(rows) > SHOW else []), "경로에 로그인할 때 쓰는 이름이 들어 있습니다. 보통 이름이나 회사 아이디라 누가 만들었는지 드러나고, 비밀번호를 뿌려 볼 때도 쓰입니다.", "가린 파일에서는 `user`로 바꿉니다."))
    if kind == "notebook":
        rows = cells_of(node)
        who = {str(u["displayName"])[:40] for _no, c in rows if isinstance(c.get("metadata"), dict) and isinstance(e := c["metadata"].get("executionInfo"), dict) and isinstance(u := e.get("user"), dict) and u.get("displayName")}
        if who:
            out.append(Finding(LOW, "코랩이 적어 둔, 실행한 사람의 이름", [safe(w, 60) for w in sorted(who)[:SHOW]], "코랩은 셀마다 누가 언제 실행했는지를 화면에 보이지 않는 칸(`executionInfo`)에 적습니다.", "가린 파일에서는 이 칸을 뺍니다. 코랩의 '설정 > 이 노트북을 저장할 때 코드 셀 출력 생략'도 켤 수 있습니다."))
        saved = [1 for _no, c in rows if c.get("outputs")]
        pictures = sum(mime.startswith("image/") or mime in ("png", "jpeg") for _no, c in rows for mime, _v in outputs_of(c)) + sum(len(c["attachments"]) for _no, c in rows if isinstance(c.get("attachments"), dict))
        facts += [("셀", f"{len(rows):,}개"), ("출력이 저장된 셀", f"{len(saved):,}개"), ("그림", f"{pictures:,}개")]
        if pictures:
            notes.append(f"그림 {pictures:,}개의 속은 보지 못합니다. 화면을 찍은 그림이나 이름이 적힌 그래프가 있는지 직접 보세요.")
    else:
        facts.append((UNIT[kind], f"{len(node['values']) if kind == 'environment' else work.entry:,}개"))
    facts.append(("가릴 값", f"{len(groups):,}개"))
    order = {"PASSWORD": 0, "KEY": 1, "TOKEN": 2, "COOKIE": 3}
    shown = sorted(firsts, key=lambda h: (order.get(h.kind, 4), h.entry))
    table = [(KINDS[h.kind], safe(h.name, 60), h.place, ", ".join(dict.fromkeys(str(x.entry) for x in groups[h.tag] if x.entry))[:40] or "-", "끄기 전까지" if h.kind in order and "until" not in h.extra else when(h, now)) for h in shown[:100]]
    if len(shown) > 100:
        notes.append(f"표에는 {len(shown):,}개 가운데 앞의 100개만 적었습니다.")
    return Looked(kind, facts, sorted(out, key=lambda f: SEVERITY_ORDER.index(f.severity)), table, notes)


def cell(code, *outputs, count=1):
    return {"cell_type": "code", "execution_count": count, "metadata": {}, "source": code.splitlines(keepends=True), "outputs": list(outputs)}


def printed(text):
    return {"output_type": "stream", "name": "stdout", "text": text.splitlines(keepends=True)}


def table(rows):
    head, *rest = rows
    html = "<table border=\"1\" class=\"dataframe\">\n<thead><tr><th></th>" + "".join(f"<th>{h}</th>" for h in head) + "</tr></thead>\n<tbody>\n" + "".join(f"<tr><th>{n}</th>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>\n" for n, row in enumerate(rest)) + "</tbody></table>"
    return {"output_type": "execute_result", "execution_count": 1, "metadata": {}, "data": {"text/html": html.splitlines(keepends=True), "text/plain": ["\n".join("  ".join(map(str, r)) for r in rows)]}}


def failed(name, value, *trace):
    return {"output_type": "error", "ename": name, "evalue": value, "traceback": [*trace, f"\x1b[0;31m{name}\x1b[0m: {value}"]}


def book_text(cells, **metadata):
    return json.dumps({"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}, **metadata}, "nbformat": 4, "nbformat_minor": 5}, ensure_ascii=False, indent=1)


def sample_book() -> str:
    key, word = letters(36, 1321), letters(14, 1322)
    return book_text([
        cell("import os\nimport pandas as pd\nTOKEN = os.environ[\"LIBRARY_TOKEN\"]\nos.environ", printed(f"environ({{'PATH': '/usr/bin', 'HOME': '/home/narae.kim', 'LIBRARY_TOKEN': '{key}', 'DB_PASSWORD': '{word}'}})\n"), count=1),
        cell("readers = pd.read_csv(\"readers.csv\")\nreaders.head(2)", table([("이름", "전화번호", "빌린 책"), ("가온", "010-0000-1234", 14), ("누리", "010-0000-5678", 9)]), count=2),
        cell("engine = connect(host=\"db.library.example\", password=os.environ[\"DB_PASSWORD\"])", failed("OperationalError", f"cannot connect: postgresql://stats:{word}@db.library.example:5432/books", "File \x1b[0;32m/home/narae.kim/work/loans/connect.py:12\x1b[0m, in connect"), count=3)])


def sample_postman() -> str:
    token = made_jwt(1323, int(datetime.now(timezone.utc).timestamp()) + 86400 * 30)
    return json.dumps({"info": {"_postman_id": "00000000-0000-4000-8000-000000000001", "name": "도서관 API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"}, "item": [
        {"name": "대출 목록", "request": {"method": "GET", "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}", "type": "string"}]}, "header": [], "url": {"raw": "https://api.library.example/loans?page=1"}},
         "response": [{"name": "성공", "originalRequest": {"method": "GET", "header": [{"key": "Authorization", "value": "Bearer " + token}], "url": {"raw": "https://api.library.example/loans?page=1"}}, "code": 200, "header": [], "cookie": [], "body": "{\"loans\": [{\"book\": 1182}]}"}]},
        {"name": "로그인", "request": {"method": "POST", "header": [], "body": {"mode": "raw", "raw": json.dumps({"id": "stats", "password": letters(12, 1324) + "!"})}, "url": {"raw": "https://api.library.example/login"}}, "response": []}],
        "variable": [{"key": "token", "value": ""}, {"key": "adminKey", "value": letters(32, 1325), "type": "secret"}]}, ensure_ascii=False, indent=1)


def register(app):
    @app.route("/tools/notebook", methods=["GET", "POST"])
    def note_tool():
        looked, error, text = None, None, ""
        if request.method == "POST":
            sample, make = request.form.get("sample", ""), request.form.get("make", "")
            text = (sample_postman() if sample == "postman" else sample_book()) if sample else sent_text()
            try:
                if make:
                    done, _work, kind, _node = clean_note(text, outputs=make != "bare")
                    return Response(done, content_type="application/json; charset=utf-8", headers={"Content-Disposition": f"attachment; filename=cleaned.{'ipynb' if kind == 'notebook' else 'json'}"})
                looked = look_note(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("note_tool.html", looked=looked, error=error)
