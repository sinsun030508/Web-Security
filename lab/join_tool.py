"""경로를 합치는 법이 다른 언어들: 바탕 폴더와 적어 낸 이름을 넣으면 언어마다 어느 파일을 가리키는지, 흔한 확인이 막는지 보여 준다.

글로만 셈하고 파일은 열지 않는다. 넣은 것은 저장하지 않는다.
"""

import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from flask import render_template, request

from lab.join_rules import DRIVE, HOME, LINUX, WINDOWS, final, inside, is_local, tidy, win_tidy
from lab.pcap_auto import hide
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_BASE, MAX_NAME = 200, 300


@dataclass
class Looked:
    base: str
    win_base: str
    name: str
    linux: list  # (언어, 부르는 방법, 가리키는 곳, 안인지)
    windows: list
    checks: list  # (확인하는 방법, 막았는지, 지나가서 닿는 곳, 안인지)
    findings: list = field(default_factory=list)


def read_input(text):
    rows = [r for r in text.replace("\r\n", "\n").split("\n")]
    while rows and not rows[-1]:
        rows.pop()
    if len(rows) != 2:
        raise ValueError("첫 줄에 바탕 폴더, 둘째 줄에 적어 낸 이름을 적어 주세요. 예) `/srv/files`와 `../secret.txt`")
    base, name = rows[0].strip(), rows[1]
    if not (base.startswith("/") or DRIVE.match(base) and base[2:3] in ("\\", "/")):
        raise ValueError("바탕 폴더는 `/srv/files`나 `C:\\srv\\files`처럼 처음부터 적어 주세요.")
    if len(base) > MAX_BASE or len(name) > MAX_NAME:
        raise ValueError(f"폴더는 {MAX_BASE}글자, 이름은 {MAX_NAME}글자까지 볼 수 있습니다.")
    if re.search(r"[\x00-\x1f]", base + name):
        raise ValueError("줄바꿈이나 빈 글자 같은 제어 글자는 볼 수 없습니다.")
    if DRIVE.match(base):
        return tidy(base[2:].replace("\\", "/")), win_tidy(base), name
    return tidy(base), win_tidy("C:" + base), name


def shown(value):
    return clean(hide(value), 400)


def join_all(calls, base, name, windows):
    out = []
    for who, call, rule in calls:
        path = rule(base, name)
        place = None if path is None else final(path, windows)
        out.append((who, call, place, None if place is None else inside(base, place, windows)))
    return out


def checks_of(base, name):
    """(확인하는 방법, 막는지, 지나간 이름)"""
    path = posixpath.join(base, name)
    return [
        ("이름에 `..`가 있으면 거절", ".." in name, name), ("`name.replace(\"../\", \"\")`로 한 번 지움", False, name.replace("../", "")), ("합친 글이 바탕으로 시작하는지 봄(정리하지 않음)", not path.startswith(base), name),
        ("정리한 뒤 `startswith(base)`", not tidy(path).startswith(base), name), ("정리한 뒤 `startswith(base + \"/\")`", not tidy(path).startswith(base.rstrip("/") + "/"), name), ("`basename(name)`만 씀", False, posixpath.basename(name)), ("Go `filepath.IsLocal(name)`", not is_local(name), name),
    ]


def look_join(text):
    base, win_base, name = read_input(text)
    checks = []
    for how, stops, left in checks_of(base, name):
        place = tidy(posixpath.join(base, left))
        checks.append((how, stops, place, inside(base, place)))
    looked = Looked(shown(base), shown(win_base), shown(name), join_all(LINUX, base, name, False), join_all(WINDOWS, win_base, name, True), checks)
    find(looked, base, name)
    looked.linux, looked.windows = ([(who, call, place and shown(place), good) for who, call, place, good in rows] for rows in (looked.linux, looked.windows))
    looked.checks = [(how, stops, shown(place), good) for how, stops, place, good in checks]
    looked.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return looked


def find(looked, base, name):
    def add(severity, title, proof, why, fix):
        looked.findings.append(Finding(severity, title, [shown(p) for p in proof], why, fix, ""))

    def lines(rows):
        places = {}
        for who, call, place, _good in rows:
            places.setdefault(place, []).append(f"{who} {call}")
        return [f"{place}   {', '.join(calls)}" for place, calls in places.items()]

    out = [r for r in looked.linux if r[3] is False and not r[2].startswith(HOME)]
    home = [r for r in looked.linux if r[2] and r[2].startswith(HOME)]
    absolute = name.startswith("/")
    if out and absolute and len(out) < len(looked.linux):
        add(HIGH, "`/`로 시작하는 이름이 바탕 폴더를 버림", lines(out), "이 함수들은 뒤의 것이 `/`로 시작하면 앞의 것을 버리고 처음부터 다시 봅니다. `..`가 없어도 서버의 어느 파일이든 가리킬 수 있습니다. Node의 `path.join`과 Go의 `filepath.Join`, PHP의 글 잇기는 바탕 안에 둡니다.", "합친 뒤에 정리하고, 바탕 폴더 안인지 봅니다.")
    elif out:
        add(HIGH, "바탕 폴더 밖을 가리킴", lines(out), "`..`는 위 폴더로 올라갑니다. 합치는 함수는 길을 정리해 줄 뿐, 밖으로 나가는 것을 막지 않습니다.", "합친 뒤에 정리하고, 바탕 폴더 안인지 봅니다. 파일 이름만 받는 곳이면 `basename`이나 정해 둔 번호를 씁니다.")
    if wrong := [f"{how.replace('`', '')}: 지나가서 {place}" for how, stops, place, good in looked.checks if not stops and not good]:
        why = "이 확인은 지나가지만 바탕 폴더 밖에 닿습니다."
        if any("startswith(base):" in w for w in wrong):
            why += " `startswith(base)`는 글의 앞만 보므로 이름의 앞이 같은 옆 폴더를 가리지 못합니다."
        if any("replace" in w for w in wrong) and "../" in name.replace("../", ""):
            why += " `../`를 한 번 지우면 남은 글자가 붙어 다시 `../`가 됩니다."
        add(HIGH, "흔한 확인을 지나감", wrong, why, "정리한 뒤에 `바탕 + \"/\"`로 시작하는지 보거나, 폴더 단위로 견주는 함수(파이썬 `is_relative_to`, 자바 `Path.startsWith`)를 씁니다. 심볼릭 링크가 있을 수 있으면 `realpath`로 정리합니다.")
    win_out = [r for r in looked.windows if r[3] is False]
    if win_out and not out:
        add(HIGH, "윈도우에서만 밖으로 나감", lines(win_out), "윈도우는 `\\`도 폴더를 나누는 글자로 읽고, `C:`처럼 드라이브로 시작하는 이름은 바탕을 버립니다. 리눅스에서는 그저 이름의 한 글자입니다. 리눅스에서 시험하면 드러나지 않습니다.", "이름에 `\\`와 `:`가 있으면 거절합니다. 확인은 그 서버의 경로 함수로 정리한 뒤에 합니다.")
    if home:
        add(MIDDLE, "루비의 `expand_path`가 홈 폴더로 감", lines(home), "`~`로 시작하면 서버를 돌리는 사용자의 홈으로 바꿉니다. 바탕 폴더는 버립니다.", "`File.absolute_path`를 쓰면 `~`를 글자로 봅니다. 합친 뒤에 바탕 폴더 안인지도 봅니다.")
    decoded = unquote(name)
    if decoded != name and not out and not inside(base, posixpath.join(base, decoded)):
        add(MIDDLE, "`%`를 한 번 더 풀면 밖으로 나감", [f"{name} -> {decoded}", tidy(posixpath.join(base, decoded))], "웹 서버나 프레임워크는 주소를 한 번 풀어 줍니다. 확인한 뒤에 앱이 또 풀면, 확인할 때는 없던 `../`가 생깁니다.", "푸는 일은 한 번만 하고, 다 푼 뒤에 확인합니다.")


def is_join(text):
    """바탕 폴더 한 줄과, 밖으로 나가려는 이름 한 줄"""
    if len(text) > MAX_BASE + MAX_NAME + 4:
        return False
    try:
        base, _win, name = read_input(text)
    except ValueError:
        return False
    return base != "/" and not re.search(r"\s", base) and bool(re.search(r"\.\.[/\\]|\.\.%2f|%2e%2e", name, re.I) or re.match(r"[A-Za-z]:|~/", name)) and " " not in name


SAMPLE = "/srv/files\n../files-old/member.csv\n"


def register(app):
    @app.route("/tools/join", methods=["GET", "POST"])
    def join_tool():
        looked = error = None
        text = SAMPLE if "sample" in request.form else ""
        if request.method == "POST":
            try:
                looked = look_join(text or sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("join_tool.html", looked=looked, error=error, text=text)
