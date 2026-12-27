"""주피터 노트북(.ipynb)과 Postman의 모음·환경 파일에서 비밀 값을 찾아 가린다. 셀이나 요청을 실행하지 않는다.

값을 찾고 이름표를 붙이는 일은 HAR과 같은 Cleaner가 한다. 여기서는 어느 칸이 코드이고 출력이고 요청인지만 안다.
"""

import json
import re

from lab.har_clean import SAFE_NAME, Cleaner, random_like
from lab.reply_tool import flat_key

NOT_NOTE = "주피터 노트북(`.ipynb`)이나 Postman에서 내보낸 모음·환경 파일(`.json`)이 아닙니다. 파일을 그대로 올리거나 내용을 통째로 붙여 넣어 주세요."
MOST = 20_000
ANSI = re.compile(r"\x1b\[[0-9;]{0,30}[A-Za-z]")
# 코드에서 `이름 = "값"`, `"이름": "값"`, `이름="값"`
SAID = re.compile(r"(?<![\w-])([\"']?)([A-Za-z_][\w.-]{1,60})(?:\1|[\"']\])\]?\s{0,3}(?::\s?str\s{0,2})?(?:=(?!=)|:)\s{0,3}[bruf]{0,2}([\"'])([^\"'\n]{4,6000})\3")
LINE = re.compile(r"^(\s{0,20}(?:%(?:set_)?env\s{1,3}|!?\s{0,2}export\s{1,3}|-e\s|env:\s)?)([A-Za-z_]\w{1,60})(=|:\s|\s(?=\S{1,2000}\s{0,3}$))([\"']?)([^\s\"']{4,6000})\4(?=\s{0,3}$)", re.M)
FLAG = re.compile(r"(?i)((?<!\S)--?(?:password|passwd|token|api[_-]?key|secret|client-secret|access-key)[= ][\"']?)([^\s\"'$&{][^\s\"'&]{3,2000})")
BEARER = re.compile(r"(?i)(\b(?:bearer|basic|token)\s{1,2})([A-Za-z0-9._~+/-]{16,6000}={0,2})(?![A-Za-z0-9._~+/=-])")
HOLE = re.compile(r"(?i)^(?:\{\{?.{0,200}\}\}?|<.{0,200}>|\[.{0,200}\]|\$.{0,200}|%.{0,60}%|x{3,}.{0,60}|(?:your|my|insert|enter|replace|add|put|paste|some|example|sample|dummy|fake|test|change|todo|here|the)[\s_.-].{0,200}|.{0,80}(?:_here|-here|\.\.\.|…|xxxx|\*{3,}|placeholder|your[_-]).{0,80}|password\d{0,3}|passwd|token|secret|api[_-]?key|changeme|username|string|(?-i:[A-Z]{2,20}(?:_[A-Z0-9]{1,20}){1,6}))$")
BLOB = re.compile(r"(;base64,[A-Za-z0-9+/=\\n]{200,})")
TABLE = re.compile(r"<table[^<>]{0,300}>.{0,400000}?</table>", re.S)
CELL = re.compile(r"(<(t[hd])\b[^<>]{0,200}>)([^<>]{0,4000})(?=</\2>)")
PERSON_DIR = re.compile(r"((?:/Users/|/home/|[A-Za-z]:\\{1,4}Users\\{1,4}))([^/\\\s:\"'<>|?*,)\]]{2,60})")
NOBODY = {"jovyan", "user", "users", "username", "ubuntu", "runner", "root", "shared", "public", "ec2-user", "default", "sagemaker-user", "codespace", "vscode", "studio-lab-user", "azureuser", "notebook", "name", "you", "me", "hadoop", "jupyter", "conda", "docker", "admin", "administrator", "circleci", "appuser", "...", "…"}
AUTH_SAFE = {"in", "key", "addauthdatato", "algorithm", "issecretbase64encoded", "tokentype", "headerprefix", "grant_type", "authurl", "accesstokenurl", "redirect_uri", "scope", "region", "service", "username", "clientid", "client_authentication", "tokenname", "queryparamkey", "realm", "signaturemethod", "version", "usebrowser", "showpassword", "challengealgorithm", "payload", "timestamp", "nonce", "extradata", "header", "type", "user", "authid"}
SEEN = {"code": "코드", "output": "출력", "error": "오류 메시지", "note": "글", "meta": "파일의 숨은 칸"}


class NoteCleaner(Cleaner):
    def __init__(self, person=True):
        super().__init__(True, person)
        self.dirs = []  # 사람 이름이 든 폴더 (이름, 몇 번째, 자리)
        self.where = ""  # 정해 두면 자리의 이름으로 이것을 쓴다

    def hide(self, kind, value, name, place, **extra):
        if HOLE.fullmatch(value.strip()) or "{{" in value and re.fullmatch(r"(?:[\w. /-]{0,40}\{\{[^{}]{1,100}\}\}){1,5}[\w. /-]{0,40}", value):
            return value  # `{{token}}`처럼 자리만 비워 둔 값
        return super().hide(kind, value, name, self.where or place, **extra)

    def folders(self, value, place):
        def change(m):
            if m[2].lower() in NOBODY or m[2].startswith(("$", "{", "<", "REDACTED", "%")) or m[2].endswith((".html", ".md", ".ipynb")):
                return m[0]
            self.dirs.append((m[2], self.entry, place))
            return m[1] + "user"
        return PERSON_DIR.sub(change, value) if "/Users/" in value or "/home/" in value or "Users\\" in value else value

    def script(self, value, place):
        """코드와 명령, 환경 변수를 찍은 글."""
        def said(m):
            if re.search(r"\s", m[4]):
                return m[0]
            name = m[2].rpartition(".")[2]
            kind = self.kind_of(name, m[4], True)
            # `token="basic"`처럼 낱말인 것은 비밀이 아니라 고른 값이다
            return m[0].replace(m[4], self.hide(kind, m[4], name, place)) if kind == "PASSWORD" and word_ok(m[4], name) or kind and random_like(m[4]) else m[0]

        def line(m):
            kind = self.kind_of(m[2], m[5], True)
            return f"{m[1]}{m[2]}{m[3]}{m[4]}{self.hide(kind, m[5], m[2], place)}{m[4]}" if kind and random_like(m[5]) and (m[1].strip() or m[3] != " ") and not re.search(r"[()\[\]{},]", m[5]) else m[0]

        if len(value) > 20_000 and "base64," in value:  # 출력에 끼운 그림과 소리. 속을 볼 수 없으니 건너뛴다
            return "".join(part if n % 2 else self.script(part, place) for n, part in enumerate(BLOB.split(value)))
        if "<table" in value and place == SEEN["output"]:
            value = TABLE.sub(lambda m: self.columns(m[0], place), value)
        value = SAID.sub(said, value)
        value = LINE.sub(line, value)
        value = FLAG.sub(lambda m: m[1] + self.hide("PASSWORD", m[2], "명령의 인자", place), value)
        value = BEARER.sub(lambda m: m[1] + (self.hide("TOKEN", m[2], "Authorization", place) if random_like(m[2]) else m[2]), value)
        return self.folders(self.text(value, place), place)

    def columns(self, table, place):
        """판다스가 그린 표에서, 머리 칸의 이름이 비밀인 열을 가린다."""
        rows = re.split(r"(?=<tr\b)", table)
        names = next(([c[3] for c in CELL.finditer(r)] for r in rows if CELL.search(r)), [])
        bad = {n: name for n, name in enumerate(names) if name and self.kind_of(name, "a" * 12 + "1", True)}
        if not bad:
            return table

        def fix(row):
            count = iter(range(1000))
            return CELL.sub(lambda m: m[1] + (self.hide(self.kind_of(bad[n], m[3], True) or "TOKEN", m[3], bad[n], place) if (n := next(count, 999)) in bad and m[2] == "td" and (random_like(m[3]) or "pass" in bad[n].lower() and len(m[3]) >= 4) else m[3]), row)
        return "".join(map(fix, rows))

    # 노트북 --------------------------------------------------------------
    def many(self, value, act):
        """줄마다 나눠 적은 글을 이어서 바꾸고 같은 모양으로 돌려준다."""
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return act("".join(value)).splitlines(keepends=True)
        return act(value) if isinstance(value, str) else value

    def output(self, node):
        out = {}
        for key, value in node.items():
            if key == "traceback" and isinstance(value, list):
                # 색을 입힌 글자가 값의 가운데를 끊으므로 색을 먼저 벗긴다
                out[key] = [self.script(ANSI.sub("", v), SEEN["error"]) if isinstance(v, str) else v for v in value]
            elif key in ("evalue", "ename", "text"):
                place = SEEN["output" if key == "text" else "error"]
                out[key] = self.many(value, lambda v, place=place: self.script(ANSI.sub("", v) if "\x1b" in v else v, place))
            elif key == "data" and isinstance(value, dict):
                out[key] = {mime: v if mime.startswith("image/") and mime != "image/svg+xml" else self.many(v, lambda v: self.script(v, SEEN["output"])) if isinstance(v, (str, list)) else self.deep(v, SEEN["output"]) for mime, v in value.items()}
            else:  # 옛 판(nbformat 3)은 html, png 같은 칸이 바로 있다
                out[key] = value if key in ("png", "jpeg", "output_type") else self.many(value, lambda v: self.script(v, SEEN["output"])) if isinstance(value, (str, list)) else self.deep(value, SEEN["meta"])
        return out

    def deep(self, node, place, level=0):
        """그 밖의 칸."""
        if level > 60:
            return None
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                kind = self.kind_of(key, value, True) if isinstance(value, str) else ""
                out[key] = self.hide(kind, value, key, place) if kind and random_like(value) else self.deep(value, place, level + 1)
            return out
        if isinstance(node, list):
            return [self.deep(v, place, level + 1) for v in node]
        return self.script(node, place) if isinstance(node, str) else node

    def cell(self, node, outputs):
        out = {}
        code = node.get("cell_type") == "code"
        for key, value in node.items():
            if key in ("source", "input"):
                out[key] = self.many(value, lambda v: self.script(v, SEEN["code" if code else "note"]))
            elif key == "outputs" and isinstance(value, list):
                out[key] = [self.output(o) if isinstance(o, dict) else o for o in value]
                if not outputs:
                    out[key] = []
            elif key in ("execution_count", "prompt_number") and not outputs:
                out[key] = None
            elif key == "attachments":
                out[key] = value
            elif key == "metadata" and isinstance(value, dict):
                out[key] = self.deep({k: v for k, v in value.items() if k != "executionInfo"}, SEEN["meta"])
            else:
                out[key] = self.deep(value, SEEN["meta"])
        return out

    def notebook(self, book, outputs=True):
        out = {}
        for key, value in book.items():
            if key == "cells" and isinstance(value, list):
                out[key] = self.cells(value, outputs)
            elif key == "worksheets" and isinstance(value, list):
                out[key] = [{**sheet, "cells": self.cells(sheet["cells"], outputs)} if isinstance(sheet, dict) and isinstance(sheet.get("cells"), list) else sheet for sheet in value]
            elif key == "metadata" and isinstance(value, dict):
                self.entry = 0  # 옛 판의 서명은 셀이 바뀌면 맞지 않으므로 뺀다
                out[key] = self.deep({k: v for k, v in value.items() if k != "signature" and (k != "widgets" or outputs)}, SEEN["meta"])
            else:
                out[key] = value
        return out

    def cells(self, rows, outputs):
        out = []
        for no, node in enumerate(rows[:MOST], 1):
            self.entry = no
            out.append(self.cell(node, outputs) if isinstance(node, dict) else node)
        return out

    # Postman -------------------------------------------------------------
    def rows(self, node, place, act=None, secret=False):
        """`[{"key": 이름, "value": 값}]`"""
        out = []
        for row in node:
            if isinstance(row, dict) and isinstance(row.get("value"), str) and isinstance(row.get("key"), (str, type(None))):
                name, value = row.get("key") or "", row["value"]
                if act:
                    done = act(name, value)
                elif secret and flat_key(name).replace("_", "") not in {flat_key(x).replace("_", "") for x in AUTH_SAFE} or row.get("type") == "secret":
                    done = self.hide("PASSWORD" if "pass" in name.lower() else "TOKEN", value, name, place) if len(value) >= 3 else value
                else:
                    kind = self.kind_of(name, value, True)
                    done = self.hide(kind, value, name, place) if kind and (random_like(value) or kind == "PASSWORD") else self.text(value, place)
                row = {**row, "value": done}
                row = {k: v if k in ("key", "value", "type") else self.deep(v, place) for k, v in row.items()}
            else:
                row = self.deep(row, place)
            out.append(row)
        return out

    def ask(self, node, place):
        """요청 하나."""
        if isinstance(node, str):
            return self.text(self.url(node, "주소"), place)
        out = {}
        for key, value in node.items():
            if key == "header" and isinstance(value, list):
                out[key] = self.rows(value, place, lambda n, v: self.header(n, v, True))
            elif key == "url":
                out[key] = self.address(value, place)
            elif key == "auth" and isinstance(value, dict):
                out[key] = self.auth(value, place)
            elif key == "body" and isinstance(value, dict):
                out[key] = {k: self.body(v, "", place, True) if k == "raw" and isinstance(v, str) else self.rows(v, place) if k in ("urlencoded", "formdata") and isinstance(v, list) else self.deep(v, place) for k, v in value.items()}
            else:
                out[key] = self.deep(value, place)
        return out

    def address(self, value, place):
        if isinstance(value, str):
            return self.text(self.url(value, "주소"), place)
        if not isinstance(value, dict):
            return value
        return {k: self.text(self.url(v, "주소"), place) if k == "raw" and isinstance(v, str) else self.rows(v, place, lambda n, v: self.text(v, place) if not (kind := self.kind_of(n, v, True)) or not random_like(v) and kind != "PASSWORD" else self.hide(kind, v, n, "주소")) if k == "query" and isinstance(v, list)
                else self.rows(v, place) if k == "variable" and isinstance(v, list) else self.deep(v, place) for k, v in value.items()}

    def auth(self, node, place):
        return {k: self.rows(v, place + "의 인증 칸", secret=True) if isinstance(v, list) else {n: self.hide("TOKEN", x, n, place + "의 인증 칸") if isinstance(x, str) and n.lower() not in AUTH_SAFE and len(x) >= 3 else x for n, x in v.items()} if isinstance(v, dict) else v for k, v in node.items()}

    def events(self, rows):
        out = []
        for row in rows:
            script = row.get("script") if isinstance(row, dict) else None
            if isinstance(script, dict) and isinstance(script.get("exec"), (list, str)):
                lines = script["exec"]
                done = self.script("\n".join(v if isinstance(v, str) else "" for v in lines) if isinstance(lines, list) else lines, "스크립트")
                row = {**row, "script": {**script, "exec": done.split("\n") if isinstance(lines, list) else done}}
            out.append(row)
        return out

    def item(self, node, level=0):
        if not isinstance(node, dict) or level > 60:
            return node
        folder = isinstance(node.get("item"), list)
        if not folder:
            self.entry += 1
            self.host = str(node.get("name") or "")[:80]
        out, asked = {}, self.entry
        for key, value in node.items():
            self.entry = self.entry if key == "item" else 0 if folder else asked
            if key == "item" and folder:
                self.entry = asked
                out[key] = [self.item(v, level + 1) for v in value]
                asked = self.entry
            elif key == "request" and isinstance(value, (dict, str)):
                out[key] = self.ask(value, "요청")
            elif key == "response" and isinstance(value, list):
                out[key] = [self.answer(v) if isinstance(v, dict) else v for v in value]
            elif key == "event" and isinstance(value, list):
                out[key] = self.events(value)
            elif key == "auth" and isinstance(value, dict):
                out[key] = self.auth(value, "모음")
            elif key == "variable" and isinstance(value, list):
                out[key] = self.rows(value, "변수")
            else:
                out[key] = self.deep(value, "설명")
        self.entry = asked
        return out

    def answer(self, node):
        """저장해 둔 예제 응답."""
        place = self.where = "저장한 예제"
        out = {}
        for key, value in node.items():
            if key == "originalRequest" and isinstance(value, (dict, str)):
                out[key] = self.ask(value, place)
            elif key == "header" and isinstance(value, list):
                out[key] = self.rows(value, place, lambda n, v: self.header(n, v, False))
            elif key == "cookie" and isinstance(value, list):
                out[key] = [{**c, "value": self.hide("COOKIE", c["value"], str(c.get("name") or c.get("key") or ""), place)} if isinstance(c, dict) and isinstance(c.get("value"), str) else c for c in value]
            elif key == "body" and isinstance(value, str):
                out[key] = self.body(value, "", place)
            else:
                out[key] = self.deep(value, place)
        self.where = ""
        return out

    def postman(self, node):
        if isinstance(node.get("collection"), dict):  # API로 받은 것은 한 겹 더 싸여 있다
            return {**node, "collection": self.postman(node["collection"])}
        if isinstance(node.get("values"), list):
            return {k: self.rows(v, "환경 변수") if k == "values" else v for k, v in node.items()}
        info = {k: self.deep(v, "설명") if k in ("name", "description") else v for k, v in node["info"].items()} if isinstance(node.get("info"), dict) else node.get("info")
        done = self.item({k: v for k, v in node.items() if k != "info"})
        return {k: info if k == "info" else done[k] for k in node}


def word_ok(value, name) -> bool:
    """`password="password"`나 칸의 이름을 적은 것이 아니라 정말 비밀번호로 쓸 법한 값인지."""
    return flat_key(value) != flat_key(name) and not SAFE_NAME.search(flat_key(name)) and bool(re.search(r"\d|[^\w\s]", value)) and not value.startswith(("--", "/", "http", "."))


def kind_of_file(node) -> str:
    if isinstance(node, dict):
        if isinstance(node.get("cells"), list) and "nbformat" in node or isinstance(node.get("worksheets"), list) and "nbformat" in node:
            return "notebook"
        inner = node["collection"] if isinstance(node.get("collection"), dict) else node
        if isinstance(inner.get("item"), list) and isinstance(inner.get("info"), dict):
            return "collection"
        if isinstance(node.get("values"), list) and ("_postman_variable_scope" in node or "name" in node and any(isinstance(v, dict) and "key" in v and "value" in v for v in node["values"][:5])):
            return "environment"
    return ""


def read_note(text) -> tuple[str, dict]:
    try:
        node = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        raise ValueError(NOT_NOTE) from None
    kind = kind_of_file(node)
    if not kind:
        raise ValueError(NOT_NOTE)
    return kind, node


def clean_note(text, outputs=True) -> tuple[str, NoteCleaner, str, dict]:
    """(가린 글, 무엇을 찾았는지, 종류, 원래 내용)"""
    kind, node = read_note(text)
    work = NoteCleaner()
    try:
        done = work.notebook(node, outputs) if kind == "notebook" else work.postman(node)
        return json.dumps(work.everywhere(done), ensure_ascii=False, indent=1), work, kind, node
    except RecursionError:
        raise ValueError(NOT_NOTE) from None
