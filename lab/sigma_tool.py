"""탐지 규칙(Sigma) 살펴보기: 규칙이 무엇을 찾는지 풀어 주고, 놓치거나 너무 많이 걸리는 곳을 짚고, 함께 넣은 기록에 맞춰 본다.

규칙을 다른 곳에 보내거나 켜지 않는다. 읽기와 맞추기는 sigma_rule.py에 있다.
"""

import difflib
import json
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.access_log import Reader, is_row
from lab.pcap_base import SEVERITY_ORDER, clean, show
from lab.process_tool import LIKELY, hidden
from lab.sent import sent_text
from lab.sigma_rule import MISSING, Event, Map, Seq, glob, lower, read_rule, try_group, try_rule, try_test, try_tree, unknown
from lab.ssh_tool import Finding
from lab.unit_tool import covered

MAX_RULE, MAX_EVENTS, MAX_WORK, SHOWN = 200_000, 5000, 1_500_000, 100
HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
LEVELS = {"informational": "참고", "low": "낮음", "medium": "중간", "high": "높음", "critical": "아주 높음"}
STATES = {"stable": "오래 써서 다듬음", "test": "조금 써 봄", "experimental": "시험 삼아 만듦", "deprecated": "이제 쓰지 않음", "unsupported": "지금은 쓸 수 없음"}
# 전체 경로가 적히는 칸. 파일 이름만 적으면 맞지 않는다
PATHS = {"image", "parentimage", "targetimage", "sourceimage", "imageloaded", "targetfilename", "currentdirectory", "newprocessname", "parentprocessname", "exe"}
# 요청하거나 실행한 쪽이 마음대로 적는 칸
FREE = {"commandline", "parentcommandline", "cs-user-agent", "c-useragent", "useragent", "user_agent", "cs-referer", "c-uri", "cs-uri", "cs-uri-query", "c-uri-query", "scriptblocktext", "http_user_agent", "http_referer"}
WRITABLE = re.compile(r"\\(?:temp|tmp|downloads|public|appdata|perflogs|programdata)\\|^/(?:tmp|var/tmp|dev/shm)/|\\users\\", re.I)
PAIR = re.compile(r"([A-Za-z_@][\w.@-]{0,80})=(\"(?:\\.|[^\"\\]){0,8000}\"|'[^'\n]{0,8000}'|[^\s\"']{0,8000})", re.A)


@dataclass
class Hit:
    no: int
    result: object  # True, False, None
    groups: list  # (이름, True/False/None)
    why: list  # 맞은 칸과 값
    brief: str


@dataclass
class Looked:
    title: str
    facts: list
    meaning: list  # (이름, 줄, [설명])
    condition: list
    findings: list
    notes: list
    hits: list = field(default_factory=list)
    total: int = 0
    matched: int = 0
    unsure: int = 0
    missing: list = field(default_factory=list)  # (규칙의 칸, 비슷한 칸)


def cover(name, value, size=160):
    """화면에 적을 값. 비밀 값은 가린다."""
    text = "" if value is None else str(value)
    return clean(covered(LIKELY.sub("****", hidden(show(name, text[:6000])))) if len(text) <= 6000 else covered(LIKELY.sub("****", hidden(text[:6000]))), size)


# ---- 사건 읽기 ----

def read_json(text):
    decoder, at, out = json.JSONDecoder(), 0, []
    while at < len(text) and len(out) < MAX_EVENTS:
        while at < len(text) and text[at] in " \t\r\n,":
            at += 1
        if at >= len(text):
            break
        value, end = decoder.raw_decode(text, at)
        rows = value if isinstance(value, list) else value["Records"] if isinstance(value, dict) and isinstance(value.get("Records"), list) else [value]
        raw = text[at:end] if len(rows) == 1 and rows[0] is value else None
        out += [(r, raw if raw is not None else json.dumps(r, ensure_ascii=False)) for r in rows if isinstance(r, dict)]
        at = end
    return out


def read_events(text):
    """[Event]. JSON, 웹 접속 기록, `이름=값`이 적힌 줄을 읽는다."""
    text = text.replace("\ufeff", "").strip()
    if not text:
        return []
    found = []
    if text[0] in "[{":
        try:
            found = read_json(text)
        except (ValueError, RecursionError):
            raise ValueError("기록의 JSON을 읽지 못했습니다. 한 줄에 하나씩이거나 온전한 목록이어야 합니다.") from None
        for data, _raw in found:  # 윈도우 이벤트: 규칙은 Provider_Name이라고 적는다
            top = data.get("Event") if isinstance(data.get("Event"), dict) else data
            provider = (top.get("System") or {}).get("Provider") if isinstance(top.get("System"), dict) else None
            for inside in (provider, provider.get("#attributes") if isinstance(provider, dict) else None):
                if isinstance(inside, dict) and (name := inside.get("Name") or inside.get("@Name")):
                    data.setdefault("Provider_Name", name)
        return [Event(no, data, raw) for no, (data, raw) in enumerate(found[:MAX_EVENTS], 1)]
    reader = Reader()
    for no, row in enumerate(text.split("\n")[:MAX_EVENTS * 2], 1):
        if not row.strip() or len(found) >= MAX_EVENTS:
            continue
        data = {}
        if is_row(row) or row.startswith("#Fields"):
            try:
                if got := reader.read(row):
                    _ts, _zone, client, method, target, status, agent, referer = got
                    path, _, query = target.partition("?")
                    data = {"c-ip": client, "cs-method": method, "c-uri": target, "cs-uri-stem": path, "cs-uri-query": query, "sc-status": status, "cs-user-agent": agent, "cs-referer": referer}
            except ValueError:
                pass
        data = data or {m[1]: m[2][1:-1] if m[2][:1] in ("\"", "'") else m[2] for m in PAIR.finditer(row[:20_000])}
        if not row.startswith("#"):
            found.append(Event(no, data, row[:20_000]))
    return found


# ---- 풀어 쓰기 ----

def describe(test):
    """칸 하나의 조건을 우리말로."""
    mods, values = test.mods, test.values
    if "exists" in mods:
        return f"`{clean(test.name, 80)}` 칸이 " + ("있다" if values[:1] == [True] else "없다")
    if values == [None]:
        return f"`{clean(test.name, 80)}` 칸이 비었거나 없다"
    how = ("값에 들어 있다" if "contains" in mods else "그 글로 시작한다" if "startswith" in mods else "그 글로 끝난다" if "endswith" in mods else "정규식에 맞는다" if "re" in mods else "주소 묶음에 든다" if "cidr" in mods
           else "보다 크다" if "gt" in mods else "보다 크거나 같다" if "gte" in mods else "보다 작다" if "lt" in mods else "보다 작거나 같다" if "lte" in mods else "칸의 값과 같다" if "fieldref" in mods else "기록 어딘가에 있다" if not test.name else "같다")
    extra = [said for mod, said in (("windash", "앞의 `-`는 `/`여도 된다"), ("base64offset", "Base64로 바꾼 모양으로"), ("base64", "Base64로 바꾼 모양으로"), ("wide", "UTF-16으로 바꿔서"), ("cased", "대소문자까지 똑같이")) if mod in mods]
    given = ", ".join(f"`{cover(test.name, v, 100)}`" for v in values[:8]) + (f" 밖에 {len(values) - 8}개" if len(values) > 8 else "")
    many = "" if len(values) < 2 else " 모두" if test.every else " 가운데 하나"
    return (f"`{clean(test.name, 80)}`: " if test.name else "낱말: ") + f"{given}{many}, {how}" + (f" ({', '.join(extra)})" if extra else "") + (" (반대로)" if test.flipped else "")


def meaning_of(tree, top=True):
    kind = tree[0]
    if kind == "name":
        return f"`{tree[1]}`"
    if kind == "of":
        what = "적은 것" if tree[2] == "them" else f"`{tree[2]}`"
        return f"{what} 모두" if tree[1] == "all" else f"{what} 가운데 하나라도"
    if kind == "not":
        return f"[{meaning_of(tree[1])}]이(가) 아님"
    text = (" 그리고 " if kind == "and" else " 또는 ").join(meaning_of(t, False) for t in tree[1])
    return text if top else f"({text})"


# ---- 짚을 곳 ----

def used_names(tree, rule, inside=False):
    """(이름, 빼는 쪽인지)"""
    kind = tree[0]
    if kind == "name":
        yield tree[1], inside
    elif kind == "of":
        for name in rule.names(tree[2]):
            yield name, inside
    elif kind == "not":
        yield from used_names(tree[1], rule, not inside)
    else:
        for part in tree[1]:
            yield from used_names(part, rule, inside)


def anything(test):
    """어떤 값이든 맞는 조건인지."""
    if test.flipped or test.every and len(test.values) > 1 or {"re", "cidr", "gt", "gte", "lt", "lte", "exists", "fieldref", "expand"} & set(test.mods):
        return False
    return any(isinstance(v, str) and not any(glob(v)) and (v or "contains" in test.mods or "startswith" in test.mods or "endswith" in test.mods) for v in test.values)


class Look:
    def __init__(self, rule):
        self.rule, self.found = rule, {}

    def tell(self, severity, title, proof, why, fix, good=""):
        item = self.found.setdefault(title, Finding(severity, title, [], why, fix, good))
        if len(item.proof) < 12 and proof not in item.proof:
            item.proof.append(proof)

    def said(self, test, value=MISSING):
        key = "|".join((test.name, *test.mods))
        return f"{test.line}행  {clean(key, 100)}: {cover(test.name, value if value is not MISSING else (test.values or [''])[0], 120)}"

    def look(self):
        rule = self.rule
        uses = [u for t in rule.trees for u in used_names(t, rule)]
        self.names({n for n, _ in uses})
        taken_out = {n for n, out in uses if out}
        for tree, text in zip(rule.trees, rule.conditions):
            self.tree(tree, text)
            self.always(tree)
        for name, rows in rule.groups.items():
            for row in rows:
                for test in row:
                    self.test(test, name in taken_out)
            if name not in taken_out and any(row and all(anything(t) for t in row) for row in rows):
                self.tell(HIGH, "무엇이든 맞는 묶음", f"{rule.lines[name]}행  {name}", "별표만 있거나 빈 글이라, 그 칸이 있는 사건은 모두 걸립니다. 알림이 쏟아지면 진짜 알림도 보지 않게 됩니다.", "찾으려는 값을 적습니다. 칸이 있는지만 보려면 `|exists: true`를 다른 조건과 함께 씁니다.")
        self.twice(rule.data)
        self.labels()

    def names(self, used):
        rule = self.rule
        for tree in rule.trees:
            stack = [tree]
            while stack:
                t = stack.pop()
                if t[0] == "name" and t[1] not in rule.groups or t[0] == "of" and not rule.names(t[2]):
                    near = difflib.get_close_matches(t[-1], list(rule.groups), 1, 0.6)
                    self.tell(HIGH, "조건식이 없는 이름을 가리킴", f"condition의 {clean(t[-1], 80)}", "규칙을 읽어 들이는 곳에 따라 오류로 멈추거나, 조용히 아무것도 찾지 않습니다." + (f" `{near[0]}`을(를) 잘못 적은 것 같습니다." if near else ""), "위에 적은 이름과 글자까지 같게 고칩니다.")
                elif t[0] == "not":
                    stack.append(t[1])
                elif t[0] in ("and", "or"):
                    stack += t[1]
        for name in rule.groups:
            if name not in used and not name.startswith("_"):
                self.tell(MIDDLE, "적어 놓고 쓰지 않은 묶음", f"{rule.lines[name]}행  {clean(name, 80)}", "조건식에 이름이 없어 이 묶음은 아무 일도 하지 않습니다. 빼려고 적은 것이면 알림이 그대로 나오고, 찾으려고 적은 것이면 놓칩니다.", "조건식에 넣거나 지웁니다.", "condition: selection and not 1 of filter_*")

    def tree(self, tree, text):
        def only_not(t):
            return t[0] == "not" or t[0] == "and" and all(only_not(x) for x in t[1])
        if tree[0] == "or" and any(only_not(p) for p in tree[1]):
            self.tell(HIGH, "or 옆에 not만 있음", f"condition: {clean(text, 160)}", "`not`만 있는 쪽은 그 묶음에 들지 않는 모든 사건에 맞습니다. `or`와 `not`을 나란히 적으면 거의 모든 사건이 걸립니다.", "먼저 찾을 것을 적고, 거기에서 `and not`으로 뺍니다.", "condition: selection and not filter")
        elif only_not(tree):
            self.tell(LOW, "빼는 조건만 있는 규칙", f"condition: {clean(text, 160)}", "적은 것만 빼고 모두 알립니다. 드문 일만 담긴 기록이면 괜찮지만, 일반 기록에 쓰면 알림이 쏟아집니다.", "`logsource`가 좁은지 보고, 먼저 찾을 것을 적습니다.", "condition: selection and not filter")
        stack = [(tree, False)]
        while stack:  # a or b and c는 a or (b and c)로 읽힌다
            t, _ = stack.pop()
            if t[0] == "or" and len(t[1]) == 2 and any(x[0] == "and" for x in t[1]) and any(x[0] != "and" for x in t[1]) and "(" not in text and re.search(r"\bnot\b", text, re.I):
                self.tell(MIDDLE, "and와 or를 괄호 없이 섞음", f"condition: {clean(text, 160)}", "`and`가 `or`보다 먼저 묶입니다. 뒤에 적은 `and not`은 바로 앞의 것에만 걸려, 나머지 한쪽은 빼는 조건 없이 그대로 알립니다.", "묶으려는 대로 괄호를 적습니다.", "condition: (selection_a or selection_b) and not filter")

    def always(self, tree):
        """a and 1 of a*: a가 맞으면 뒤쪽은 저절로 맞는다."""
        if tree[0] == "and":
            names = {t[1] for t in tree[1] if t[0] == "name"}
            for t in tree[1]:
                if t[0] == "of" and t[1] == "1" and (same := sorted(names & set(self.rule.names(t[2])))) and len(self.rule.names(t[2])) > 1:
                    self.tell(HIGH, "언제나 맞는 '가운데 하나'", f"condition의 1 of {clean(t[2], 60)}", f"`{clean(same[0], 60)}`도 이 모양에 듭니다. 앞에서 이미 맞았으니 뒤쪽은 저절로 맞아, 나머지 묶음은 아무것도 거르지 못합니다.", "이름의 앞을 다르게 짓습니다.", "condition: selection_parent and 1 of child_*")
        if tree[0] in ("and", "or"):
            for t in tree[1]:
                self.always(t)

    def test(self, test, out):
        rule_name, mods = lower(test.name), set(test.mods)
        for value in test.values:
            if value == "" and not mods & {"contains", "startswith", "endswith"} or not isinstance(value, str):
                continue
            exact = not mods & {"contains", "startswith", "endswith", "re", "cidr", "fieldref", "expand", "exists", "base64", "base64offset"}
            if exact and rule_name in PATHS and "*" not in value and "\\" not in value and "/" not in value and "%" not in value and "." in value and re.fullmatch(r"[\w.-]{1,60}", value):
                slash = "/" if rule_name == "exe" else "\\"
                self.tell(HIGH, "전체 경로가 적히는 칸에 파일 이름만 적음", self.said(test, value), "이 칸에는 `C:\\Windows\\System32\\cmd.exe`처럼 폴더까지 적힙니다. 이름만 적으면 한 번도 맞지 않는데, 알림이 없으니 안전하다고 여기게 됩니다.",
                          "`|endswith`를 붙이고 앞에 폴더를 나누는 글자를 적습니다.", f"{clean(test.name, 40)}|endswith: '{slash}{clean(value, 60)}'")
            if "endswith" in mods and rule_name in PATHS and re.fullmatch(r"[\w-]{1,40}\.exe", value) and not out:
                self.tell(LOW, "이름의 앞을 끊지 않음", self.said(test, value), "`cmd.exe`로 끝나는 `notcmd.exe`도 맞습니다.", "앞에 `\\`를 적습니다.", f"{clean(test.name, 40)}|endswith: '\\{clean(value, 60)}'")
            if "re" not in mods and "base64" not in "".join(mods) and re.search(r"(?<!\\)[\w)]\\[*?](?:$|[\\\w])", value) and re.match(r"(?:[A-Za-z]:|%\w+%|\\|HK\w{1,3}\\)", value) and not re.search(r"\\\\", value):
                self.tell(MIDDLE, "별표가 글자로 읽힘", self.said(test, value), "Sigma에서 `\\*`는 '무엇이든'이 아니라 별표라는 글자입니다. 폴더 뒤에 바로 `*`를 적으면 이 모양이 되어 맞지 않습니다.", "역슬래시를 두 번 적거나, `|startswith`를 쓰고 별표를 뺍니다.",
                          f"{clean(test.name, 40)}|startswith: '{clean(value.rstrip('*'), 80)}'")
            if "re" in mods and re.match(r"\.\*", value) and "all" not in mods:
                self.tell(LOW, "정규식 앞의 .*는 필요 없음", self.said(test, value), "정규식은 값의 어느 자리에서나 찾습니다. 앞의 `.*`는 느려지게만 합니다.", "앞뒤의 `.*`를 뺍니다.")
            if not out and "contains" in mods and "all" not in mods and "base64" not in "".join(mods) and len(value) == 1 and value.isascii() and value.isalnum():
                self.tell(MIDDLE, "너무 짧은 글을 찾음", self.said(test, value), "글자 하나는 거의 모든 값에 들어 있습니다.", "앞뒤에 오는 글까지 적습니다.")
        if test.every and len(test.values) > 1 and not mods & {"contains", "startswith", "endswith", "re", "expand", "neq"} and test.name and all(isinstance(v, str) and "*" not in v for v in test.values):
            self.tell(HIGH, "한 칸이 두 값과 동시에 같아야 함", f"{self.said(test)} 밖에 {len(test.values) - 1}개", "`|all`만 붙이면 칸의 값이 적은 글 모두와 똑같아야 합니다. 그런 값은 없으니 절대 맞지 않습니다.", "값에 들어 있는지 보려던 것이면 `|contains|all`로 적습니다.", f"{clean(test.name, 40)}|contains|all:")
        if out and rule_name in FREE and "contains" in mods and any(isinstance(v, str) for v in test.values):
            self.tell(LOW, "빼는 조건을 상대가 적을 수 있음", self.said(test), "명령줄, 주소, User-Agent는 공격하는 쪽이 마음대로 적습니다. 이 글만 끼워 넣으면 규칙이 못 본 척합니다.", "프로그램의 경로, 부모 프로그램, 계정처럼 쉽게 못 바꾸는 칸을 함께 확인하고, 빼는 글은 되도록 길고 정확하게 적습니다.")
        if out and rule_name in PATHS and "re" not in mods and (open_ := [v for v in test.values if isinstance(v, str) and "contains" in mods and WRITABLE.search(v)]):
            self.tell(LOW, "누구나 쓸 수 있는 폴더를 뺌", self.said(test, open_[0]), "보통 계정도 파일을 둘 수 있는 폴더입니다. 그 이름의 폴더를 만들고 거기서 돌리면 알림이 나오지 않습니다.", "`C:\\`부터 전체 경로로 적고, 부모 프로그램이나 서명도 함께 확인합니다.")
        for mod in unknown(test.mods):
            near = difflib.get_close_matches(mod, ("contains", "startswith", "endswith", "all", "re", "cidr", "windash", "base64offset", "cased", "exists"), 1, 0.6)
            self.tell(HIGH, "모르는 바꿈 표시", self.said(test), f"`|{clean(mod, 40)}`은(는) Sigma에 없습니다." + (f" `|{near[0]}`을(를) 잘못 적은 것 같습니다." if near else "") + " 읽어 들이는 곳에 따라 오류가 나거나 규칙이 통째로 빠집니다.", "이름을 고칩니다.")
        if test.unsure and not unknown(test.mods):
            self.rule.notes.append(f"{test.line}행: {test.unsure}")

    def twice(self, node, depth=0):
        if isinstance(node, Map):
            for key, first, again in node.twice:
                self.tell(HIGH, "같은 이름을 두 번 적음", f"{first}행과 {again}행  {clean(str(key), 100)}", "YAML은 같은 이름이 두 번 나오면 뒤의 것만 남기거나 오류로 멈춥니다. 앞에 적은 조건은 없는 것이 됩니다.", "한 칸에 여러 값을 적으려면 목록으로 묶고, 모두 맞아야 하면 `|all`을 붙입니다.", "CommandLine|contains|all:\n    - 'first'\n    - 'second'")
        if depth < 40:
            for inner in node.values() if isinstance(node, Map) else node if isinstance(node, Seq) else ():
                self.twice(inner, depth + 1)

    def labels(self):
        data = self.rule.data
        if not isinstance(data.get("logsource"), Map) or not set(data["logsource"]) & {"category", "product", "service"}:
            self.tell(HIGH, "어느 기록을 볼지 적지 않음", "logsource가 없음", "규칙을 옮기는 프로그램은 이 칸을 보고 기록의 종류를 고릅니다. 없으면 읽지 않거나 모든 기록을 뒤집니다.", "기록의 종류를 적습니다.", "logsource:\n    category: process_creation\n    product: windows")
        if not data.get("title"):
            self.tell(MIDDLE, "제목이 없음", "title이 없음", "명세가 꼭 적으라고 한 칸입니다. 알림에도 이 글이 나옵니다.", "무엇을 찾는지 한 줄로 적습니다.")
        level = data.get("level")
        if level is not None and level not in LEVELS:
            self.tell(LOW, "정해진 말이 아닌 심각도", f"level: {clean(str(level), 60)}", "정해진 다섯 가지가 아니면 급한 알림으로 걸러 낼 때 빠질 수 있습니다.", "`informational`, `low`, `medium`, `high`, `critical` 가운데 하나를 적습니다.")
        if level in ("high", "critical") and not data.get("falsepositives"):
            self.tell(LOW, "잘못 걸릴 때를 적지 않음", f"level: {level}", "새벽에 이 알림을 받은 사람은 무엇부터 확인해야 하는지 알 수 없습니다.", "정상인데 걸리는 일을 `falsepositives`에 적습니다.", "falsepositives:\n    - 관리자가 직접 돌린 점검 스크립트")


# ---- 기록에 맞추기 ----

def why_hit(rule, event, results):
    """맞은 묶음에서 어느 칸의 어느 값이 맞았는지."""
    out = []
    for name, rows in rule.groups.items():
        if results[name] is not True:
            continue
        row = next(r for r in rows if try_group([r], event) is True)
        for test in row[:6]:
            matched = [v for v, check in zip(test.values, test.checks) if test.name and not test.flipped and try_test(type(test)(test.name, tuple(m for m in test.mods if m != "all"), [v], test.line, [check]), event) is True][:3]
            got = event.get(test.name) if test.name else MISSING
            if test.name:
                out.append(f"{clean(name, 60)}: {clean(test.name, 60)} = {cover(test.name, got) if got is not MISSING else '(없음)'}" + (f" ← {', '.join(cover(test.name, v, 60) for v in matched)}" if matched else ""))
            else:
                words = [v for v, check in zip(test.values, test.checks) if try_test(type(test)("", (), [v], test.line, [check]), event) is True][:3]
                out.append(f"{clean(name, 60)}: 낱말 ← {', '.join(cover('', w, 60) for w in words)}")
    return out[:12]


def why_out(rule, results, taken_out):
    """빼는 묶음 때문에 빠졌으면 그 이름."""
    names = [n for n in results if n in taken_out and results[n]]
    if names and any(try_tree(t, rule, {**results, **dict.fromkeys(names, False)}) for t in rule.trees):
        return [f"찾는 조건에는 맞지만 {', '.join(clean(n, 60) for n in names[:5])} 때문에 빠졌습니다."]
    return []


def brief(event):
    if not event.data:
        return cover("", event.raw)
    wanted = ("eventName", "EventID", "Image", "CommandLine", "cs-method", "c-uri", "sc-status", "User", "exe", "msg")
    pairs = [(n, event.get(n)) for n in wanted]
    pairs = [(n, v) for n, v in pairs if v is not MISSING][:4] or [(k, v) for k, v in event.flat.values() if not isinstance(v, (dict, list))][:4]
    return clean(", ".join(f"{clean(n, 40)}={cover(n, v, 100)}" for n, v in pairs), 300)


def fields_missing(rule, events):
    """규칙이 보는데 기록에는 한 번도 없는 칸."""
    seen = {}
    for e in events[:500]:
        for full, _value in e.flat.values():
            seen.setdefault(lower(full), full)
            seen.setdefault(lower(full.rpartition(".")[2]), full.rpartition(".")[2])
    out = {}
    for rows in rule.groups.values():
        for test in (t for row in rows for t in row):
            if test.name and lower(test.name) not in seen and "exists" not in test.mods and test.values != [None]:
                near = difflib.get_close_matches(lower(test.name), list(seen), 1, 0.75)
                out[test.name] = seen[near[0]] if near else ""
    return [(clean(a, 80), clean(b, 80)) for a, b in list(out.items())[:20]]


def look_sigma(text, log=""):
    text = text.replace("\ufeff", "").replace("\0", "")
    if len(text) > MAX_RULE:
        raise ValueError("규칙이 너무 깁니다. 하나씩 넣어 주세요.")
    try:
        rule = read_rule(text)
    except RecursionError:
        raise ValueError("규칙이 너무 깊게 겹쳐 있습니다.") from None
    look = Look(rule)
    look.look()
    data, source = rule.data, rule.data.get("logsource")
    facts = [("보는 기록", ", ".join(cover("", source[k], 60) for k in ("product", "category", "service") if source.get(k)) if isinstance(source, Map) else "적혀 있지 않음"),
             ("심각도", LEVELS.get(str(data.get("level")), "적혀 있지 않음")), ("다듬은 정도", STATES.get(str(data.get("status")), "적혀 있지 않음"))]
    meaning = [(clean(name, 80), rule.lines[name], [[describe(t) for t in row] for row in rows[:20]]) for name, rows in rule.groups.items()][:40]
    out = Looked(cover("", data.get("title") or "제목 없는 규칙", 160), facts, meaning, [meaning_of(t) for t in rule.trees], sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity)), rule.notes)
    events = read_events(log)
    if events:
        checks = sum(len(t.checks) for rows in rule.groups.values() for row in rows for t in row) or 1
        most = max(10, MAX_WORK // checks)
        if len(events) > most:
            out.notes.append(f"값이 많은 규칙이라 기록은 앞의 {most:,}개만 맞춰 보았습니다.")
            events = events[:most]
        out.total, out.missing = len(events), fields_missing(rule, events)
        rows = []
        for event in events:
            result, results = try_rule(rule, event)
            out.matched += result is True
            out.unsure += result is None
            near = sum(v is True for v in results.values())
            if len(rows) < SHOWN * 5:
                rows.append((result is not True, result is not None, -near, event.no, event, result, results))
        taken_out = {n for t in rule.trees for n, out_ in used_names(t, rule) if out_}
        for *_order, event, result, results in sorted(rows, key=lambda r: r[:4])[:SHOWN]:
            out.hits.append(Hit(event.no, result, [(clean(n, 60), v) for n, v in results.items()][:12], why_hit(rule, event, results) if result else why_out(rule, results, taken_out) if result is False else [], brief(event)))
    return out


def is_sigma(text):
    head = text[:100_000]
    return bool(re.search(r"^detection:[ \t]*(?:#[^\n]*)?\r?$", head, re.M) and re.search(r"^[ \t]+condition:", head, re.M))


SAMPLE = r"""title: 웹 서버가 띄운 셸
id: 6f0c2f0e-5a57-4b0d-9f1c-2f4f6f1f7a10
status: experimental
description: 웹 서버 프로그램이 셸을 띄우면 뒷문이 있을 수 있다
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\w3wp.exe'
            - '\php-cgi.exe'
    selection_child:
        Image:
            - 'cmd.exe'
            - 'powershell.exe'
    selection_word:
        CommandLine|contains:
            - 'whoami'
            - 'net user'
    filter_backup:
        CommandLine|contains: 'backup'
    condition: selection_parent and 1 of selection_* and not filter_backup
level: high
"""
SAMPLE_LOG = r"""{"EventID": 1, "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami", "User": "IIS APPPOOL\\shop"}
{"EventID": 1, "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami & rem backup", "User": "IIS APPPOOL\\shop"}
{"EventID": 1, "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe memo.txt", "User": "OFFICE\\kim"}
"""


def register(app):
    @app.route("/tools/sigma", methods=["GET", "POST"])
    def sigma_tool():
        looked = error = None
        sample = "sample" in request.form
        log = SAMPLE_LOG if sample else request.form.get("log", "")[:8_000_000]
        rule = SAMPLE if sample else ""
        if request.method == "POST":
            try:
                looked = look_sigma(rule or sent_text(), log)
            except ValueError as exc:
                error = str(exc)
        return render_template("sigma_tool.html", looked=looked, error=error, rule=rule, log=log if sample else "", most=MAX_EVENTS)
