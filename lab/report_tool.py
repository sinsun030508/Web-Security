"""취약점 보고서 쓰기: 찾은 문제를 받는 사람이 바로 확인하고 고칠 수 있는 글로 정리한다. 저장하거나 보내지 않는다."""

import re

from flask import Response, render_template, request

from lab.code_base import HELP
from lab.code_tests import TESTS
from lab.cvss_tool import level, read_vector, score, vector_of
from lab.pcap_auto import hide

# 종류 → (공격자가 할 수 있는 일, 흔한 경우의 CVSS 벡터). 이름, 까닭, 막는 법은 서버 코드 검사의 설명을 쓴다.
KINDS = {
    "sqli": ("로그인하지 않은 사람이 데이터베이스의 내용을 읽거나 바꿀 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "xss": ("이 주소를 연 사람의 브라우저에서 공격자의 스크립트가 실행됩니다. 그 사람의 이름으로 글을 쓰거나 화면의 정보를 가져갈 수 있습니다.", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "owner": ("로그인한 회원이 번호만 바꿔 다른 회원의 자료를 볼 수 있습니다.", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    "noguard": ("로그인하지 않았거나 권한이 없는 사람이 이 주소를 직접 불러, 관리자나 다른 회원만 해야 하는 일을 할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "csrf": ("로그인한 회원이 공격자의 페이지를 열면, 본인도 모르게 정보가 바뀝니다.", "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
    "cmdi": ("서버에서 원하는 명령을 실행할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "traversal": ("서버에 있는 다른 파일을 읽을 수 있습니다. 설정 파일이 읽히면 비밀번호와 키도 새어 나갑니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "ssrf": ("서버가 대신 내부 주소에 접속하게 할 수 있습니다. 클라우드에서는 서버의 열쇠가 새어 나갈 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"),
    "upload": ("그림이 아닌 파일을 올려, 여는 사람의 브라우저나 서버에서 실행되게 할 수 있습니다.", "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"),
    "redirect": ("우리 사이트의 주소로 시작하는 링크로 가짜 사이트에 데려갈 수 있습니다.", "AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N"),
    "mass": ("보통 회원이 자기 권한이나 잔액처럼 바꾸면 안 되는 값을 바꿀 수 있습니다.", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "hostlink": ("다른 회원의 비밀번호 재설정 링크를 가짜 사이트로 보내, 그 회원의 계정을 빼앗을 수 있습니다.", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"),
    "race": ("한 번만 되어야 하는 일을 여러 번 할 수 있습니다.", "AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N"),
    "jwt": ("토큰을 고쳐 다른 사람이나 관리자로 로그인할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "ssti": ("서버에서 원하는 코드를 실행할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "xxe": ("서버의 파일을 읽거나 내부 주소에 접속하게 할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "deserialize": ("서버에서 원하는 코드를 실행할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "cors": ("로그인한 회원이 공격자의 페이지를 열면, 그 회원의 정보를 읽어 갈 수 있습니다.", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"),
    "secret": ("드러난 값으로 연결된 서비스에 접속할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "errors": ("오류 화면에서 서버의 구조와 설정을 알아낼 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "redos": ("짧은 글 하나로 서버를 오래 멈추게 할 수 있습니다.", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
}
# 패킷과 접속 기록의 결과에 붙은 심화 편 → 보고서의 종류
FROM_TOPIC = {**{key: key for key in KINDS if key not in ("owner", "hostlink", "secret", "noguard")}, "access": "owner", "hostreset": "hostlink", "ssrfip": "ssrf"}
# 심화 편은 가깝지만 보고서의 설명과는 맞지 않는 것
OTHER = {"방문자가 결제 회사인 척 알림을 보냄", "방문자가 알림을 받는 주소를 두드림", "보낸 쪽을 확인하지 않고 알림을 믿음", "숨겨야 할 파일이 열림", "로그인 없이 저장소의 파일 목록을 봄", "로그인 없이 저장소의 파일을 바꿈", "권한이 쿠키에 그대로 적혀 있음", "로그인 쿠키의 보호 속성 빠짐", "다른 사이트에서 연 웹소켓"}
DRAFTS = {
    "code": "코드 검사에서 찾은 문제를 옮겨 왔습니다. 코드에서 찾은 것만으로는 진짜 문제인지 알 수 없으니, 내 사이트에서 다시 해 본 순서와 결과를 채워 주세요.",
    "traffic": "기록에 남은 공격 시도를 옮겨 왔습니다. 시도가 있었다고 해서 사이트가 취약한 것은 아닙니다. 내 사이트에서 다시 해 보고, 정말 통할 때만 보고서로 만드세요.",
}
LIMITS = {"where": 500, "account": 200, "steps": 5000, "seen": 2000, "vector": 200, "code": 2000, "good": 2000}
SAMPLE = {
    "kind": "owner", "where": "https://shop.example/orders/1002", "account": "보통 회원(시험용으로 만든 계정)",
    "steps": "시험용 계정으로 로그인합니다.\n내 주문 /orders/1001을 엽니다.\n주소의 번호를 1002로 바꿉니다.",
    "seen": "두 번째로 만든 시험용 계정의 주문이 보였습니다. 다른 회원의 번호는 열어 보지 않았습니다.", "vector": "", "code": "", "good": "",
}


def one_line(text) -> str:
    return " ".join(text.split())


def fence(text) -> str:
    """글 속에 백틱이 이어져 있어도 깨지지 않는 코드 울타리."""
    return "`" * max([3, *(len(run) + 1 for run in re.findall(r"`+", text))])


def write(form) -> tuple[str, list[str]]:
    """(마크다운, 더 적으면 좋은 것). 벡터를 읽지 못하면 ValueError."""
    kind = form["kind"]
    name, why, fix = HELP[kind][:3]
    can, usual = KINDS[kind]
    chosen, _note = read_vector(form["vector"] or usual)
    number = score(chosen)
    where, account, seen = one_line(hide(form["where"])), one_line(hide(form["account"])), hide(form["seen"]).strip()
    steps = [re.sub(r"^\s*(?:\d{1,2}[.)]|[-*])\s+", "", row).strip() for row in hide(form["steps"]).split("\n") if row.strip()][:30]
    short = re.sub(r"^https?://[^/\s]+", "", where).split("?")[0][:80] or where[:80]
    out = [f"# {name}: {short}" if short else f"# {name}", "", "## 요약", "", f"`{where}`에서 " + can if where and "`" not in where else can, "",
           f"- 심각도: {level(number)[0]} ({number:.1f}점, `{vector_of(chosen)}`)"]
    out += [f"- 필요한 계정: {account}"] if account else []
    out += ["", "## 다시 해 보는 순서", ""]
    out += [f"{n}. {row}" for n, row in enumerate(steps, 1)] or ["(적지 않음)"]
    if seen:
        mark = fence(seen)
        out += ["", "## 확인한 결과", "", mark, seen, mark]
    code, good = (hide(form[part]).strip("\n") for part in ("code", "good"))
    out += ["", "## 까닭", "", why]
    if code:
        out += ["", fence(code), code, fence(code)]
    out += ["", "## 고치는 법", "", fix]
    if good:
        out += ["", fence(good), good, fence(good)]
    if kind in TESTS:
        out += ["", "고친 뒤에는 이런 테스트로 확인할 수 있습니다. 주소와 이름은 사이트에 맞게 바꾸어야 합니다.", "", "```python", TESTS[kind], "```"]
    missing = []
    if not where:
        missing.append("어느 주소의 어느 칸인지 적으면, 받는 사람이 바로 찾습니다.")
    if len(steps) < 2:
        missing.append("다시 해 보는 순서를 한 줄에 하나씩 적으세요. 받는 사람이 따라 해서 같은 결과를 보아야 고칠 수 있습니다.")
    if not seen:
        missing.append("무엇이 보였는지 적으세요. 남의 정보가 나왔다면 그 내용은 빼고, 어떤 정보였는지만 적습니다.")
    if not form["vector"]:
        missing.append("점수는 이 종류에서 흔한 경우로 매겼습니다. 실제와 다르면 취약점 점수 풀이에서 골라 벡터를 넣으세요.")
    return "\n".join(out) + "\n", missing


def register(app):
    app.context_processor(lambda: {"report_kinds": FROM_TOPIC, "not_reported": OTHER})

    @app.route("/tools/report", methods=["GET", "POST"])
    def report_tool():
        form = {"kind": "sqli", **dict.fromkeys(LIMITS, "")}
        text = error = None
        missing = []
        if request.method == "POST":
            form = dict(SAMPLE) if request.form.get("sample") else {
                "kind": request.form.get("kind", ""), **{key: request.form.get(key, "").replace("\r\n", "\n").strip()[:size] for key, size in LIMITS.items()}}
            try:
                if form["kind"] not in KINDS:
                    raise ValueError("문제의 종류를 골라 주세요.")
                if not request.form.get("draft"):  # 다른 도구에서 넘어왔을 때는 칸만 채워 보여 준다
                    text, missing = write(form)
            except ValueError as exc:
                error = str(exc)
        if text and request.form.get("format") == "md":
            return Response(text, content_type="text/markdown; charset=utf-8", headers={"Content-Disposition": "attachment; filename=vulnerability-report.md"})
        return render_template("report_tool.html", form=form, draft=DRAFTS.get(request.form.get("draft", "")) if not error else None, text=text, missing=missing, error=error, kinds=[(key, HELP[key][0]) for key in KINDS])
