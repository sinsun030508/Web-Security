"""Git 기록에 남은 비밀 값 찾기: 지금은 지웠어도 예전 커밋에 남아 있는 비밀번호와 키를 찾는다.

내 컴퓨터의 저장소를 읽기만 하고, 아무것도 바꾸거나 보내지 않는다. 값은 가려서 보여 준다.

실행: python -m lab.code_history 저장소폴더
      python -m lab.code_history 저장소폴더 --out 보고서.txt
"""

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from lab.code_base import KNOWN_KEY, PLACEHOLDER, URL_PASSWORD, is_secret
from lab.code_other import SECRET_LINE
from lab.pcap_base import clean

MAX_FOUND, MAX_LINE = 200, 2000
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
# 남이 만든 저장소의 설정이 프로그램을 실행하지 못하게 끈다.
GIT = ["git", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false", "-c", "log.showSignature=false"]
SKIP = re.compile(r"(?:^|/)(?:node_modules|vendor|site-packages)/|(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock)$|"
                  r"\.(?:min\.js|map|svg|lock)$", re.I)
SECRET_FILE = re.compile(r"(?:^|/)(?:\.env(?:\.(?!example|sample|template|dist)[\w.-]+)?|id_rsa|id_ed25519|\.htpasswd|\.npmrc|\.pypirc|"
                         r"[^/]+\.(?:pem|key|p12|pfx|kdbx))$", re.I)
PRACTICE = re.compile(r"(?:^|/)(?:tests?|specs?|fixtures?|examples?|samples?|docs?)/|(?:^|/)test_|\.(?:md|rst)$|example|sample", re.I)
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w{1,60})\s*[=:]\s*([^\s\"'#]{6,300})\s*$")
KEY_START = re.compile(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----")
SETTINGS = re.compile(r"(?:^|/)\.env|\.(?:ya?ml|ini|cfg|conf|properties|toml)$", re.I)


@dataclass
class Found:
    kind: str
    name: str  # 변수 이름이나 파일 이름
    commit: str
    date: str
    file: str
    still: bool = False  # 지금 코드에도 있는지
    practice: bool = False  # 시험이나 설명용 파일


def values_in(line, file, before=""):
    """한 줄에서 (종류, 이름, 비밀 값)을 찾는다."""
    line = line[:MAX_LINE]
    known = KNOWN_KEY.search(line)
    if known:
        yield "서비스 키", known.group()[:4] + "…", known.group()
        return
    if KEY_START.search(before) and re.match(r"\s*[\"']?[A-Za-z0-9+/=]{40}", line):
        yield "비밀 키 파일", "PRIVATE KEY", line.strip()
        return
    link = URL_PASSWORD.search(line)
    if link and not PLACEHOLDER.match(link.group(2)) and link.group(2).lower() not in ("password", "pass", "pwd"):
        yield "주소에 적힌 비밀번호", link.group(1).split("://")[0] + "://", link.group(2)
    pairs = [(m.group(1) or m.group(3), m.group(2) or m.group(4)) for m in SECRET_LINE.finditer(line)]
    if SETTINGS.search(file):
        pairs += [m.groups() for m in [ENV_LINE.match(line)] if m]
    for name, value in pairs:
        if is_secret(name, value):
            yield "비밀 값", name, value


def run(folder, *args, given=None):
    return subprocess.run([*GIT, "-C", str(folder), *args], input=given, capture_output=True, creationflags=NO_WINDOW)


def read_history(rows):
    """git log -p의 줄에서 (커밋, 날짜, 파일, 종류, 이름, 값)을 차례로 꺼낸다."""
    commit = date = file = before = ""
    header = False
    for raw in rows:
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if line.startswith("\x01"):
            commit, _, date = line[1:].partition(" ")
        elif line.startswith("diff --git "):
            header, file, before = True, "", ""
        elif header and line.startswith("+++ "):
            file = line[4:].strip().strip('"').removeprefix("b/")
            if SECRET_FILE.search(file):
                yield commit, date, file, "비밀 파일", file, ""
        elif line.startswith("@@"):
            header, before = False, ""
        elif not header and line.startswith("+") and file and not SKIP.search(file):
            text = line[1:]
            for kind, name, value in values_in(text, file, before):
                yield commit, date, file, kind, name, value
            before = text


def scan(folder) -> tuple[list[Found], bool]:
    """처음 들어간 커밋부터 본다. 같은 값은 처음 한 번만 알린다."""
    check = run(folder, "rev-parse", "--git-dir")
    if check.returncode:
        raise ValueError("Git 저장소가 아니거나 읽을 수 없습니다: " + check.stderr.decode("utf-8", "replace").strip()[:200])
    command = [*GIT, "-C", str(folder), "log", "--all", "--reverse", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
               "--no-renames", "--diff-filter=AM", "--src-prefix=a/", "--dst-prefix=b/", "--date=short", "--format=%x01%h %ad"]
    found, more = {}, False
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=NO_WINDOW) as process:
        for commit, date, file, kind, name, value in read_history(process.stdout):
            key = value or file
            practice = bool(PRACTICE.search(file))
            if key in found and (practice or not found[key].practice):
                continue  # 시험 파일에서 먼저 본 값이 실제 코드에도 있으면 실제 코드 쪽을 알린다.
            if key not in found and len(found) >= MAX_FOUND:
                more = True
                process.kill()
                break
            found[key] = Found(kind, clean(name, 80), commit, date, clean(file, 160), practice=practice)
    for key, item in found.items():
        if item.kind == "비밀 파일":
            item.still = bool(run(folder, "ls-tree", "--name-only", "HEAD", "--", ":(top)" + key).stdout.strip())
        else:
            # 값이 다른 프로그램에 보이는 명령 인자에 담기지 않게 표준 입력으로 넘긴다.
            item.still = run(folder, "grep", "-q", "-F", "-f", "-", "HEAD", given=key.encode()).returncode == 0
    order = sorted(found.values(), key=lambda f: (f.practice, not f.still))
    return order, more


def as_text(name, found, more) -> str:
    real = [f for f in found if not f.practice]
    lines = [f"Git 기록 검사 보고서: {name}", f"비밀 값 {len(real)}개, 시험이나 설명용으로 보이는 값 {len(found) - len(real)}개", ""]
    for number, f in enumerate(found, 1):
        lines += [f"{number}. [{'낮음' if f.practice else '높음'}] {f.kind}: {f.name}", f"   처음 들어간 곳: {f.commit} ({f.date}) {f.file}",
                  "   지금 코드: " + ("아직 있음" if f.still else "지웠지만 기록에 남아 있음"), ""]
    if more:
        lines += [f"너무 많아 {MAX_FOUND}개까지만 찾았습니다.", ""]
    if real:
        lines += ["해야 할 일 (순서대로)",
                  "   1. 그 비밀번호나 키를 새로 발급받고 옛것을 쓸 수 없게 합니다. 한 번 올라간 값은 이미 새어 나갔다고 봐야 합니다.",
                  "   2. 코드에서는 환경 변수로 읽고, 그 파일을 .gitignore에 넣습니다.",
                  "   3. 기록에서도 지우려면 git filter-repo를 씁니다. 모든 커밋 번호가 바뀌므로 함께 쓰는 사람과 먼저 상의하세요.", ""]
    elif not found:
        lines += ["알려진 모양의 비밀 값은 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.code_history", description="Git 기록에 남은 비밀 값 찾기")
    parser.add_argument("folder", nargs="?", default=".", help="검사할 Git 저장소 폴더")
    parser.add_argument("--out", help="보고서를 저장할 텍스트 파일")
    args = parser.parse_args(argv)
    try:
        found, more = scan(args.folder)
    except FileNotFoundError:
        print("Git을 찾지 못했습니다. https://git-scm.com 에서 설치해 주세요.", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"검사하지 못했습니다: {exc}", file=sys.stderr)
        return 1
    text = as_text(Path(args.folder).resolve().name, found, more)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"보고서를 저장했습니다: {args.out}")
    else:
        sys.stdout.reconfigure(errors="replace")  # 한글 Windows 콘솔에 없는 글자 대비
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
