"""취약점 점수 풀이: CVSS 3.1의 기본 점수를 계산하고, 항목마다 무슨 뜻인지 풀어 준다.

계산은 FIRST의 CVSS 3.1 명세를 그대로 따른다. 점수는 심각한 정도일 뿐, 내 사이트에서 얼마나 급한지와는 다르다.
"""

import math
import re
from dataclasses import dataclass

from flask import render_template, request, url_for

# 항목 → (이름, 묻는 것, {값: (이름, 뜻, 무게)}). 값은 점수가 높은 것부터 적는다.
METRICS = {
    "AV": ("공격하는 곳", "어디에서 공격할 수 있나요?", {
        "N": ("인터넷", "인터넷 어디에서나 공격할 수 있습니다.", .85), "A": ("가까운 네트워크", "같은 와이파이나 사내망에 있어야 합니다.", .62),
        "L": ("그 컴퓨터 안", "이미 그 컴퓨터에 들어와 있거나, 사용자가 파일을 열게 해야 합니다.", .55), "P": ("손으로 직접", "기계를 직접 만져야 합니다.", .2)}),
    "AC": ("공격의 까다로움", "운이나 특별한 조건이 필요한가요?", {
        "L": ("쉬움", "언제 해도 똑같이 통합니다.", .77), "H": ("까다로움", "때를 맞추거나 중간에 끼어드는 것처럼, 공격자가 마음대로 못 하는 조건이 필요합니다.", .44)}),
    "PR": ("필요한 권한", "먼저 로그인해야 하나요?", {
        "N": ("없음", "로그인하지 않아도 됩니다.", .85), "L": ("보통 회원", "보통 회원으로 로그인해야 합니다.", .62), "H": ("관리자", "관리자처럼 큰 권한이 있어야 합니다.", .27)}),
    "UI": ("다른 사람의 행동", "피해자가 무언가 해야 하나요?", {
        "N": ("필요 없음", "피해자가 아무것도 하지 않아도 됩니다.", .85), "R": ("필요함", "피해자가 링크를 누르거나 페이지를 열어야 합니다.", .62)}),
    "S": ("번지는 범위", "취약한 프로그램 밖까지 피해가 가나요?", {
        "C": ("밖으로 번짐", "취약한 것은 서버인데 다른 사용자의 브라우저가 당하는 것처럼, 다른 곳까지 피해가 갑니다.", 0), "U": ("그 안에서 끝남", "취약한 프로그램이 다루는 것에서 끝납니다.", 0)}),
    "C": ("새어 나감", "정보를 얼마나 볼 수 있나요?", {
        "H": ("모두", "모든 정보나 비밀번호 같은 핵심 정보를 봅니다.", .56), "L": ("일부", "일부만 보거나, 볼 것을 고를 수 없습니다.", .22), "N": ("없음", "볼 수 없습니다.", 0)}),
    "I": ("바뀜", "정보를 얼마나 바꿀 수 있나요?", {
        "H": ("모두", "마음대로 바꾸거나, 바뀌면 큰일 나는 것을 바꿉니다.", .56), "L": ("일부", "일부만 바꿉니다.", .22), "N": ("없음", "바꿀 수 없습니다.", 0)}),
    "A": ("멈춤", "서비스를 얼마나 멈출 수 있나요?", {
        "H": ("완전히", "서비스를 쓸 수 없게 만듭니다.", .56), "L": ("조금", "느려지거나 가끔 끊깁니다.", .22), "N": ("없음", "멈추지 않습니다.", 0)}),
}
PR_CHANGED = {"N": .85, "L": .68, "H": .5}  # 밖으로 번지면 권한의 무게가 달라진다
LEVELS = [(9, "매우 높음", "높음"), (7, "높음", "높음"), (4, "중간", "중간"), (.1, "낮음", "낮음"), (0, "없음", "낮음")]  # (이상, 이름, 색)
EXTRA = re.compile(r"(?:E|RL|RC|CR|IR|AR|MAV|MAC|MPR|MUI|MS|MC|MI|MA):[A-Z]")
EXAMPLES = [
    ("Log4Shell (CVE-2021-44228)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "공개된 점수입니다. 로그에 글자 한 줄을 남기게 하는 것만으로 서버에서 명령을 실행했습니다."),
    ("Heartbleed (CVE-2014-0160)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "공개된 점수입니다. 서버의 메모리를 읽기만 했는데도, 그 안에 비밀번호와 인증서의 키가 있었습니다."),
    ("실습: SQL 인젝션으로 로그인", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "로그인 없이 관리자가 되어 자료를 보고 바꿉니다."),
    ("실습: 저장형 XSS", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", "회원이 글을 쓰고, 다른 사람이 그 글을 열어야 합니다. 피해는 그 사람의 브라우저에서 생깁니다."),
    ("실습: 남의 주문 보기", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "회원이면 누구나 번호만 바꿔 다른 사람의 주문을 봅니다."),
    ("실습: CSRF로 이메일 바꾸기", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", "공격자는 로그인할 필요가 없지만, 로그인한 피해자가 링크를 열어야 합니다."),
]


@dataclass
class Row:
    key: str
    name: str
    value: str
    chosen: str
    why: str
    easier: str  # 한 칸 더 막았을 때의 값
    lower: float | None  # 그때의 점수


def round_up(number) -> float:
    """소수 첫째 자리로 올림. 명세처럼 실수의 오차를 없애려고 정수로 셈한다."""
    whole = round(number * 100_000)
    return whole / 100_000 if whole % 10_000 == 0 else (whole // 10_000 + 1) / 10


def score(chosen: dict) -> float:
    weight = {key: METRICS[key][2][value][2] for key, value in chosen.items()}
    wide = chosen["S"] == "C"
    if wide:
        weight["PR"] = PR_CHANGED[chosen["PR"]]
    lost = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    impact = 7.52 * (lost - .029) - 3.25 * (lost - .02) ** 15 if wide else 6.42 * lost
    if impact <= 0:
        return 0.0
    ease = 8.22 * weight["AV"] * weight["AC"] * weight["PR"] * weight["UI"]
    return round_up(min((impact + ease) * (1.08 if wide else 1), 10))


def level(number):
    return next((name, color) for least, name, color in LEVELS if number >= least)


def read_vector(text: str):
    """(고른 값들, 알릴 말). 읽지 못하면 ValueError."""
    text = text.strip().strip("()[]\"'").upper()[:500]
    head = re.match(r"CVSS:(\d\.\d)/", text)
    if head and head[1].startswith("4"):
        raise ValueError("CVSS 4.0은 계산하는 방법이 전혀 달라 아직 읽지 못합니다. 같은 취약점의 3.1 벡터를 찾아 넣어 주세요.")
    if re.search(r"\bAU:[NSM]\b", text):
        raise ValueError("오래된 CVSS 2.0 벡터입니다. 3.1 벡터를 넣어 주세요.")
    chosen, skipped = {}, 0
    for part in filter(None, text[head.end() if head else 0:].split("/")):
        key, _, value = part.partition(":")
        if key in METRICS and value in METRICS[key][2]:
            if key in chosen:
                raise ValueError(f"`{key}`가 두 번 적혀 있습니다.")
            chosen[key] = value
        elif EXTRA.fullmatch(part):
            skipped += 1
        else:
            raise ValueError("CVSS 3.1 벡터로 읽지 못했습니다. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` 모양으로 넣어 주세요.")
    missing = [key for key in METRICS if key not in chosen]
    if missing:
        raise ValueError(f"빠진 항목이 있습니다: {', '.join(missing)}")
    return chosen, "시간이나 환경에 따라 고치는 항목은 빼고, 기본 점수만 계산했습니다." if skipped else ""


def vector_of(chosen) -> str:
    return "CVSS:3.1/" + "/".join(f"{key}:{chosen[key]}" for key in METRICS)


def explain(chosen) -> list[Row]:
    now, rows = score(chosen), []
    for key, (name, _ask, values) in METRICS.items():
        order = list(values)
        after = order[order.index(chosen[key]) + 1:][:1]
        lower = score({**chosen, key: after[0]}) if after else None
        rows.append(Row(key, name, chosen[key], values[chosen[key]][0], values[chosen[key]][1], values[after[0]][0] if after else "",
                        lower if lower is not None and lower < now else None))
    return rows


def register(app):
    @app.get("/tools/cvss")
    def cvss_tool():
        chosen = note = error = None
        if request.args.get("vector", "").strip():
            try:
                chosen, note = read_vector(request.args["vector"])
            except ValueError as exc:
                error = str(exc)
        elif any(key in request.args for key in METRICS):
            chosen = {key: request.args.get(key, "") for key in METRICS}
            if any(value not in METRICS[key][2] for key, value in chosen.items()):
                chosen, error = None, "여덟 항목을 모두 골라 주세요."
        result = score(chosen) if chosen else None
        examples = [(name, url_for("cvss_tool", vector=vector), score(read_vector(vector)[0]), why) for name, vector, why in EXAMPLES]
        return render_template("cvss_tool.html", chosen=chosen, note_text=note, error=error, result=result, level=level(result) if chosen else None, level_of=level,
                               vector=vector_of(chosen) if chosen else "", rows=explain(chosen) if chosen else [], metrics=METRICS, examples=examples)
