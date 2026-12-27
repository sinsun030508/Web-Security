"""git 커밋 기록 살펴보기: `git log`와 `git fetch`의 출력에서 남의 이름을 쓴 커밋, 옮겨진 태그, 조용히 바뀐 자동 실행 파일을 찾는다.

커밋의 이름과 메일은 쓰는 사람이 적는 글일 뿐이다. 그래서 서명, 평소의 메일, 바뀐 파일을 서로 맞춰 본다.
메일 주소는 앞부분을 가리고, 붙여 넣은 기록은 저장하지 않는다. git은 실행하지 않는다.
"""

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import Response, render_template, request

from lab.log_check import MAX_LOG, unpack
from lab.pcap_base import Findings, clean
from lab.run_log import say

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_COMMITS, MAX_FILES, SHOWN = 60_000, 3000, 200
KNOWN, SIGNED, DAY = 10, 0.9, 86_400
COMMAND = """\
git fetch --tags 2>&1 | tee fetch.txt
git log --all --no-renames --name-status --format='commit %H%nparents %P%nauthor %an <%ae> %aI%ncommitter %cn <%ce> %cI%nsign %G? %GK%nrefs %D%nsubject %s' > commits.txt"""

START = re.compile(r"commit ([0-9a-f]{40}(?:[0-9a-f]{24})?)(?: \((.{1,2000})\))?")
WHO = re.compile(r"(author|committer) (.{0,300}?) ?<([^<>]{0,300})> (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:?\d\d))")
PLAIN_WHO = re.compile(r"(Author|Commit): {1,8}(.{0,300}?) ?<([^<>]{0,300})>")
PLAIN_DATE = re.compile(r"(AuthorDate|CommitDate|Date): {1,8}(.{10,40})")
SIGN = re.compile(r"sign ([GBUXYREN])(?: (\S{0,100}))?")
STATUS = re.compile(r"([ACDMRTU]\d{0,3})\t(.{1,1000})")
SPOKEN = [  # --show-signature가 적는 글
    (re.compile(r"gpg: BAD signature|Signature verification failed|Could not verify signature"), "B"), (re.compile(r"gpg: Can't check signature|gpg\.ssh\.allowedSignersFile needs"), "E"),
    (re.compile(r"gpg: Good signature from .{0,300}\[(?:unknown|undefined)\]|Good \"git\" signature with "), "U"), (re.compile(r"gpg: Good signature|Good \"git\" signature for "), "G"),
]
# git fetch와 git push가 적는 줄. 앞의 한 글자는 어느 언어에서나 같다
MOVED = re.compile(r" ?(?P<flag>[ +!*t=-]) (?P<what>\[[^\]\n]{1,40}\]|[0-9a-f]{7,64}\.{2,3}[0-9a-f]{7,64}) {1,40}(?P<from>[^\s>]{1,200}) {1,40}-> (?P<to>\S{1,200})(?: {1,4}\((?P<why>[^)\n]{1,80})\))?\s{0,4}")
CLOBBER = re.compile(r"would clobber existing tag")
MAIN = re.compile(r"(?:.{0,100}/)?(?:main|master|trunk|develop|production|prod|stable|release(?:[/_-].{1,80})?|v?\d[\w.-]{0,30})")

# 저장소를 받거나 올리기만 해도 도는 파일
AUTO = re.compile(
    r"\.github/(?:workflows|actions)/.{1,300}|(?:.{0,300}/)?action\.ya?ml|\.gitlab-ci\.yml|\.gitlab/ci/.{1,300}|(?:.{0,300}/)?Jenkinsfile|\.circleci/.{1,300}|\.travis\.yml|azure-pipelines\.yml|bitbucket-pipelines\.yml|\.drone\.yml|\.woodpecker(?:/.{1,300}|\.yml)"
    r"|\.(?:husky|githooks)/.{1,300}|\.?lefthook\.ya?ml|\.pre-commit-(?:config|hooks)\.yaml|\.vscode/(?:tasks|settings|launch)\.json|\.devcontainer/.{1,300}|\.envrc|\.(?:claude|cursor)/.{1,300}|\.mcp\.json"
    r"|(?:.{0,300}/)?(?:\.npmrc|\.yarnrc(?:\.yml)?|\.pnpmfile\.cjs|binding\.gyp|gradle/wrapper/.{1,80}|\.mvn/.{1,80})")
# 짓거나 설치할 때 도는 파일
BUILD = re.compile(r"(?:.{0,300}/)?(?:package\.json|setup\.py|conftest\.py|build\.rs|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|Makefile(?:\.am)?|configure(?:\.ac)?|CMakeLists\.txt|Dockerfile|extconf\.rb|Rakefile|[^/]{1,80}\.(?:m4|gemspec|csproj|targets))")
SMALL = re.compile(r"(?:docs?|chore|style)?(?:\([^)]{0,40}\))?:? {0,2}(?:fix(?:ed|es)? {1,2}(?:a |the |some |small |minor ){0,2})?(?:typos?|readme|spelling|grammar|comments?|whitespaces?|formatting|오타|맞춤법|문서|주석|띄어쓰기|설명)\b.{0,200}|docs?(?:\([^)]{0,40}\))?: .{0,200}|.{0,60}(?:오타|맞춤법|띄어쓰기).{0,60}", re.I)
AIDS = re.compile(r"(?:.{0,300}/)?(?:docs?|spelling|spell|markdown|lint|links?|typos?|pages|website|site)[\w.-]{0,40}(?:/.{0,200})?", re.I)
BOTS = re.compile(r"\[bot\]|\bbot\b|dependabot|renovate|github-actions|weblate", re.I)
WEB = {"noreply@github.com"}
ASK = "그 사람에게 **커밋이 아닌 다른 길로**(전화, 메신저) 직접 올렸는지 묻습니다. "


@dataclass
class Commit:
    no: int
    sha: str
    refs: str = ""
    parents: list = field(default_factory=list)
    author: str = ""
    mail: str = ""
    at: float = 0
    committer: str = ""
    by: str = ""
    done: float = 0
    sign: str = ""  # 비어 있으면 적히지 않은 것
    key: str = ""
    subject: str = ""
    files: list = field(default_factory=list)


@dataclass
class Looked:
    commits: int
    period: str
    findings: list
    people: list
    moved: list
    notes: list


def when(text):
    """적힌 시각을 UTC 초로. git의 날짜 모양 세 가지를 읽는다."""
    text = text.strip()
    for shape in ("%Y-%m-%dT%H:%M:%S%z", "%a %b %d %H:%M:%S %Y %z", "%Y-%m-%d %H:%M:%S %z"):
        try:
            return datetime.strptime(text, shape).timestamp()
        except (ValueError, OverflowError):
            pass
    return 0


def day(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M") if ts else "모름"


def covered(mail):
    """메일 주소의 앞부분을 가린다. 누구인지 견줄 수 있게 첫 글자와 도메인만 남긴다."""
    front, _, end = mail.partition("@")
    return f"{clean(front[:1], 1)}****@{say(end, 80)}" if end else "****"


def read_commits(text):
    """기록을 (커밋 목록, 태그와 가지가 움직인 줄)로 읽는다. 커밋은 적힌 차례이며, 보통 새것이 먼저다."""
    commits, moved, now = [], [], None
    for no, row in enumerate(text.splitlines(), 1):
        if row.startswith("commit ") and (m := START.fullmatch(row.rstrip())):
            if len(commits) >= MAX_COMMITS:
                break
            now = Commit(no, m[1], m[2] or "")
            commits.append(now)
        elif "->" in row and (m := MOVED.fullmatch(row)):
            moved.append((no, m))
        elif now is None or not row.strip():
            continue
        elif row.startswith("    "):  # 보통 모양의 커밋 메시지
            now.subject = now.subject or row.strip()[:300]
        elif now.subject:  # 제목 뒤에 남는 것은 파일 이름뿐이다
            m = STATUS.fullmatch(row)
            if len(now.files) < MAX_FILES:
                name = (m[2].split("\t")[-1] if m else row).strip('"')
                now.files.append(((m[1][0] if m else "M"), name[:500]))
        elif row.startswith("subject"):
            now.subject = row[8:308].strip() or "(제목 없음)"
        else:
            read_field(now, row)
    spoken = any(c.sign for c in commits)  # --show-signature는 서명이 없으면 아무것도 적지 않는다
    for c in commits:
        c.sign = c.sign or ("N" if spoken else "")
        c.committer, c.by, c.done = c.committer or c.author, c.by or c.mail, c.done or c.at
    return commits, moved


def read_field(now, row):
    if m := WHO.fullmatch(row):
        if m[1] == "author":
            now.author, now.mail, now.at = m[2], m[3].lower(), when(m[4])
        else:
            now.committer, now.by, now.done = m[2], m[3].lower(), when(m[4])
    elif m := SIGN.fullmatch(row.rstrip()):
        now.sign, now.key = m[1], m[2] or ""
    elif row.startswith("parents"):
        now.parents = row[8:].split()[:20]
    elif row.startswith("refs"):
        now.refs = row[5:2000]
    elif m := PLAIN_WHO.fullmatch(row):
        if m[1] == "Author":
            now.author, now.mail = m[2], m[3].lower()
        else:
            now.committer, now.by = m[2], m[3].lower()
    elif m := PLAIN_DATE.fullmatch(row):
        if m[1] == "CommitDate":
            now.done = when(m[2])
        else:
            now.at = when(m[2])
    elif row.startswith("Merge: "):
        now.parents = row[7:].split()[:20]
    else:
        for shape, letter in SPOKEN:
            if shape.match(row) and now.sign != "B":
                now.sign = letter
                break


def shown(c, more=""):
    return f"{c.sha[:10]}  {day(c.done)}  {say(c.author, 60)} <{covered(c.mail)}>  {say(c.subject, 100)}" + (f"  [{more}]" if more else "")


def tell(out, key, c, severity, title, why, fix, more=""):
    out.add(key, c.no, shown(c, more), severity=severity, title=title, where="", why=why, fix=fix, filter="", deep="")


def one_apart(a, b):
    """한 글자만 바뀌거나 더해지거나 빠졌는지."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    at = next((n for n, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return a[at + 1:] == b[at + 1:] or a[at:] == b[at + 1:] or a[at + 1:] == b[at:]


def near(usual, mail):
    """두 메일이 한 글자만 다르면 어느 쪽이 다른지. GitHub이 번호를 붙여 주는 메일은 이름만 바꾼 것이라 뺀다."""
    (front, _, end), (front2, _, end2) = usual.partition("@"), mail.partition("@")
    if not end or not end2 or "@" in end + end2:
        return ""
    if front == front2 and min(len(end), len(end2)) > 5 and one_apart(end, end2):
        return "도메인"
    if end == end2 and "noreply" not in end and min(len(front), len(front2)) > 7 and one_apart(front, front2):
        return "@ 앞의 이름"
    return ""


def find_moved(moved, out):
    rows = []
    for no, m in moved:
        flag, name, end, why = m["flag"], m["from"], m["to"], m["why"] or ""
        line = say(m[0].strip(), 200)
        if flag == "t" or flag == "!" and CLOBBER.search(why):
            rows.append((no, line, "태그가 다른 커밋으로 옮겨짐"))
            out.add(("tag",), no, line, severity=HIGH, title="이미 받은 태그가 다른 커밋을 가리키게 됨", where="", filter="", deep="",
                    why="내 컴퓨터에 있던 태그와 서버의 태그가 서로 다른 커밋입니다. 태그는 누구나 다시 붙일 수 있어서, `@v3`처럼 태그로 적어 둔 곳은 **아무것도 고치지 않아도 다른 코드를 받습니다.** 큰 판의 태그(`v3`)를 새 판마다 일부러 옮기는 저장소도 있습니다.",
                    fix="`git rev-parse 태그`와 `git ls-remote --tags origin`으로 두 커밋을 적고, `git diff 옛커밋 새커밋`으로 달라진 줄을 읽습니다. 확인하기 전에는 `--force`로 받지 않습니다. 쓰는 쪽은 태그 대신 커밋 번호 40자로 적습니다.")
        elif flag == "+":
            big = MAIN.fullmatch(end)
            rows.append((no, line, "가지의 지난 기록이 바뀜"))
            out.add(("force", bool(big)), no, line, severity=MIDDLE if big else LOW, title="배포하는 가지의 지난 기록이 덮어써짐" if big else "작업 가지의 지난 기록이 덮어써짐", where="", filter="", deep="",
                    why="`+`와 `...`은 앞의 커밋에 이어 붙인 것이 아니라, 있던 커밋을 버리고 다른 것으로 바꿨다는 뜻입니다. " + ("함께 쓰는 가지에서는 드문 일이고, 지워진 커밋에 무엇이 있었는지 기록만으로는 보이지 않습니다." if big else "혼자 쓰는 가지를 다듬을 때 흔한 일입니다."),
                    fix="`git log 새커밋..옛커밋`으로 사라진 커밋을, `git log 옛커밋..새커밋`으로 새로 들어온 커밋을 봅니다. 배포하는 가지는 저장소 설정에서 강제로 올리지 못하게 막습니다.")
        elif flag == "-":
            rows.append((no, line, "서버에서 지워짐"))
        elif flag == "!":
            rows.append((no, line, "받거나 올리지 못함"))
    return rows


def find_people(old_first, out):
    """평소의 메일과 서명을 먼저 배우고, 거기서 벗어난 커밋을 찾는다. 커밋은 오래된 것부터 온다."""
    mails, signs = defaultdict(Counter), defaultdict(lambda: [0, 0])  # 이름 → 메일, 메일 → [모두, 서명]
    good = {c.mail for c in old_first if c.sign == "G"}
    web = Counter(bool(c.sign not in ("", "N")) for c in old_first if c.by in WEB and c.sign)
    for c in old_first:
        name = c.author.casefold().strip()
        used = mails[name]
        if name and c.mail and c.mail not in used and sum(used.values()) >= KNOWN // 2:
            usual = used.most_common(1)[0][0]
            if place := near(usual, c.mail):
                tell(out, ("near", usual, c.mail), c, HIGH if place == "도메인" else MIDDLE, "늘 쓰던 메일과 한 글자만 다른 메일로 쓴 커밋", f"이 이름은 그때까지 {sum(used.values()):,}번을 `{covered(usual)}`로 썼습니다. 커밋에는 어떤 이름과 메일이든 적을 수 있어, 눈으로는 같은 사람처럼 보이게 꾸민 것일 수 있습니다. 메일을 잘못 적어 둔 것일 수도 있습니다.",
                     ASK + "아니라면 그 커밋에서 바뀐 파일을 모두 읽습니다.", f"평소 {covered(usual)}, {place}이 다름")
        used[c.mail] += 1
        if c.sign == "B":
            tell(out, ("bad",), c, HIGH, "서명이 커밋의 내용과 맞지 않음", "서명한 뒤에 커밋이 바뀌었거나, 다른 커밋의 서명을 옮겨 붙인 것입니다. 저절로 이렇게 되는 일은 거의 없습니다.", "그 커밋을 쓰지 않습니다. 서명한 사람의 컴퓨터에 있는 같은 커밋과 견줘, 어느 줄이 다른지 봅니다.")
        elif c.sign == "R":
            tell(out, ("revoked",), c, MIDDLE, "취소한 열쇠로 서명한 커밋", "주인이 더는 쓰지 않겠다고 알린 열쇠입니다. 잃어버려서 취소했다면 남이 서명했을 수 있습니다. 취소하기 전에 만든 커밋도 이렇게 나옵니다.", "취소한 날과 커밋한 날을 견줍니다. 커밋이 뒤라면 " + ASK)
        elif c.sign == "U" and c.mail in good:
            tell(out, ("unknown", c.mail), c, MIDDLE, "확인된 열쇠를 쓰던 사람이 모르는 열쇠로 서명함", "같은 사람의 다른 커밋은 아는 열쇠로 서명했습니다. 새 컴퓨터를 샀을 수도, 남이 자기 열쇠로 서명했을 수도 있습니다. 서명이 있다는 것만으로는 누구인지 모릅니다.", ASK + "맞다면 새 열쇠를 아는 열쇠 목록에 더합니다.", say(c.key, 24))
        total, signed = signs[c.mail]
        if c.sign == "N" and total >= KNOWN and signed / total >= SIGNED and c.by == c.mail and len(c.parents) < 2 and not BOTS.search(c.author):
            tell(out, ("unsigned", c.mail), c, MIDDLE, "늘 서명하던 사람의 서명 없는 커밋", f"이 메일로 된 앞선 커밋 {total:,}개 가운데 {signed:,}개에 서명이 있습니다. 이름과 메일은 누구나 적을 수 있지만 서명은 열쇠가 있어야 합니다. 새 컴퓨터에 설정을 빠뜨렸을 수도 있습니다.",
                 ASK + "서명을 꼭 하기로 했다면 저장소 설정에서 서명 없는 커밋을 받지 않게 합니다.")
        if c.sign:
            signs[c.mail][0] += 1
            signs[c.mail][1] += c.sign != "N"
        if c.by in WEB and c.sign == "N" and web[True] >= KNOWN and web[True] / (web[True] + web[False]) >= SIGNED:
            tell(out, ("web",), c, MIDDLE, "GitHub 화면에서 만들었다고 적혔지만 서명이 없는 커밋", "GitHub의 화면에서 합치거나 고친 커밋에는 GitHub의 서명이 붙습니다. 이 기록의 다른 것에는 모두 있는데 여기에만 없으니, 커밋한 사람 칸을 손으로 `noreply@github.com`이라고 적었을 수 있습니다.", "저장소의 화면에서 그 커밋에 `Verified`가 있는지 보고, 어느 요청(PR)으로 들어왔는지 찾습니다.")
    return mails, signs


def find_files(old_first, out):
    seen = Counter()
    for c in old_first:
        bot, first = BOTS.search(c.author), not seen[c.mail]
        seen[c.mail] += 1
        if len(c.parents) > 1 or not c.files:
            continue
        auto = [name for _, name in c.files if AUTO.fullmatch(name) and not AIDS.fullmatch(name.rsplit("/", 1)[-1])]
        build = [name for _, name in c.files if BUILD.fullmatch(name)]
        if (auto or build) and SMALL.fullmatch(c.subject.strip()):
            tell(out, ("quiet", bool(auto)), c, MIDDLE if auto else LOW, "글만 고쳤다는 커밋이 저절로 도는 파일을 바꿈" if auto else "글만 고쳤다는 커밋이 짓는 파일을 바꿈", "제목은 오타나 문서를 고쳤다고 하는데, 함께 바뀐 파일은 저장소를 받거나 올릴 때 명령을 실행합니다. 살펴보는 사람은 이런 제목을 대충 넘기기 쉽습니다. 그 파일의 주석만 고쳤다면 괜찮습니다.",
                 "`git show 커밋 -- 파일`로 바뀐 줄을 읽습니다. 저절로 도는 파일은 정한 사람이 꼭 살펴보게 `CODEOWNERS`에 적습니다.", say((auto or build)[0], 80))
        elif auto and first and not bot and seen.total() > KNOWN and len(c.files) < 200:
            tell(out, ("first",), c, LOW, "처음 보는 메일의 첫 커밋이 저절로 도는 파일을 바꿈", "CI, 훅, 편집기 설정은 받는 사람이나 서버에서 바로 명령을 실행합니다. 이 기록에서 처음 나온 메일입니다. 새로 온 동료의 첫 일일 때도 많습니다.",
                 "누가 살펴보고 합쳤는지 확인하고, 밖으로 나가는 주소나 비밀 값을 읽는 줄이 더해졌는지 봅니다.", say(auto[0], 80))
        odd = next((name for how, name in c.files if how == "A" and PACKED.fullmatch(name)), "")
        if odd and build:
            tell(out, ("packed",), c, MIDDLE, "읽을 수 없는 시험 파일과 짓는 파일을 함께 바꿈", "압축 파일과 이진 파일은 살펴볼 때 화면에 보이지 않습니다. 2024년 xz-utils에서는 시험 자료처럼 꾸민 압축 파일에 든 코드를 짓는 스크립트가 꺼내 실행했습니다.",
                 "짓는 파일의 바뀐 줄이 그 시험 파일을 읽는지 봅니다. 시험 자료는 만드는 방법을 함께 적게 합니다.", say(odd, 80))


PACKED = re.compile(r"(?:.{0,300}/)?(?:tests?|spec|fixtures?|testdata|samples?)/.{0,300}\.(?:xz|lzma|bz2|gz|zst|7z|bin|dat|o|so|a|exe|dll|dylib|wasm)", re.I)


def find_times(old_first, out):
    done = {c.sha: c.done for c in old_first}
    for c in old_first:
        if c.at and c.done and c.at - c.done > DAY:
            tell(out, ("ahead",), c, LOW, "쓴 때가 커밋한 때보다 뒤임", "쓴 때는 커밋한 때보다 늦을 수 없습니다. 두 시각 모두 컴퓨터의 시계나 쓰는 사람이 정합니다. 시계가 틀렸거나 일부러 적은 것입니다.", "이 커밋의 시각은 증거로 쓰지 않습니다. 서버가 적은 올린 때(감사 기록, 저장소의 활동 화면)로 차례를 맞춥니다.", f"쓴 때 {day(c.at)}")
        older = [done[p] for p in c.parents if done.get(p)]
        if c.done and older and max(older) - c.done > DAY:
            tell(out, ("back",), c, LOW, "바로 앞 커밋보다 하루 넘게 이른 시각이 적힘", "뒤에 붙인 커밋인데 시각은 더 이릅니다. 오래전부터 있던 것처럼 보이게 하거나, 시각으로 거르는 조사를 피하려고 적을 수 있습니다. 시계가 틀린 컴퓨터일 때도 많습니다.", "이 커밋의 시각은 증거로 쓰지 않습니다. 서버가 적은 올린 때로 차례를 맞춥니다.", f"앞 커밋 {day(max(older))}")


def look_git(text):
    cut, text = len(text) > MAX_LOG, text[:MAX_LOG].lstrip("\ufeff").replace("\0", "")
    if not text.strip():
        raise ValueError("커밋 기록을 붙여 넣거나 파일을 골라 주세요.")
    commits, moved = read_commits(text)
    if not commits and not moved:
        raise ValueError("커밋이나 `git fetch`의 결과를 찾지 못했습니다. 아래 명령의 출력을 그대로 넣어 주세요.")
    out, old_first = Findings(), commits[::-1]
    if len(commits) > 1 and commits[0].done < commits[-1].done:
        old_first = commits
    rows = find_moved(moved, out)
    mails, signs = find_people(old_first, out)
    find_files(old_first, out)
    find_times(old_first, out)
    looked = Looked(len(commits), "", out.sorted()[:SHOWN], [], rows[:SHOWN], [])
    times = [c.done for c in commits if c.done]
    looked.period = f"{day(min(times))} ~ {day(max(times))} (UTC)" if times else "커밋 없음"
    names = {c.author.casefold().strip(): c.author for c in commits}
    for name, used in sorted(mails.items(), key=lambda x: -x[1].total())[:30]:
        signed = sum(signs[m][1] for m in used if m in signs)
        total = sum(signs[m][0] for m in used if m in signs)
        looked.people.append((say(names[name], 60) or "(이름 없음)", used.total(), " · ".join(f"{covered(m)} {n:,}번" for m, n in used.most_common(4)) + (f" 외 {len(used) - 4}가지" if len(used) > 4 else ""), f"{signed:,} / {total:,}" if total else "모름"))
    note = looked.notes.append
    if cut or len(commits) >= MAX_COMMITS:
        note("기록이 커서 앞부분만 봤습니다. `git log -5000`처럼 개수를 정해 뽑으세요.")
    if commits and not any(c.sign for c in commits):
        note("서명을 확인한 결과가 없어 서명은 보지 못했습니다. 아래 명령으로 다시 뽑으세요.")
    elif any(c.sign == "E" for c in commits) and not any(c.sign in "GU" for c in commits if c.sign):
        note("서명은 있지만 이 컴퓨터에 그 사람들의 공개 열쇠가 없어 맞는지 확인하지 못했습니다(`E`). 서명이 있다는 것과 맞다는 것은 다릅니다. 공개 열쇠를 들여온 뒤 다시 뽑으세요.")
    if commits and not any(c.files for c in commits):
        note("바뀐 파일이 적혀 있지 않아 파일은 보지 못했습니다. `--name-status`를 붙여 다시 뽑으세요.")
    if not moved:
        note("`git fetch`의 결과가 없어 태그가 옮겨졌는지는 보지 못했습니다. **커밋 기록에는 태그가 옮겨진 흔적이 남지 않습니다.** 전에 받아 둔 저장소에서 `git fetch --tags`를 실행하면 드러납니다.")
    note("같은 사람이 회사와 집에서 다른 메일을 쓰는 일은 흔합니다. 여기에 나오지 않았다고 해서 그 사람이 쓴 커밋이라는 보증은 아닙니다. 서명만이 그것을 보증합니다.")
    return looked


def is_git_log(text):
    head = text[:20_000]
    if re.search(r"^commit [0-9a-f]{40}(?:[0-9a-f]{24})?(?: \(.{1,500}\))?\r?$", head, re.M) and re.search(r"^(?:[Aa]uthor:? {1,8}.{0,200}<|parents )", head, re.M):
        return True
    return sum(bool(MOVED.fullmatch(r)) for r in head.splitlines()[:200] if "->" in r) >= 1 and bool(re.search(r"^(?:From|To) \S", head, re.M))


def as_text(looked):
    lines = ["git 커밋 기록 보고서", f"커밋 {looked.commits:,}개, {looked.period}", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", *(f"   {row}" for row in f.evidence), f"   까닭: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "").replace("**", "")


def written(rows, refs={}):
    """(번호, 이름, 메일, 시각, 서명, 제목, 파일)을 위 명령의 출력 모양으로. 새것이 먼저 온다."""
    out, before = [], ""
    for sha, name, mail, at, sign, subject, files in rows:
        out.append(f"commit {sha}\nparents {before}\nauthor {name} <{mail}> {at}\ncommitter {name} <{mail}> {at}\nsign {sign}\nrefs {refs.get(sha, '')}\nsubject {subject}\n\n" + "".join(f"{f}\n" for f in files))
        before = sha
    return "".join(reversed(out))


def numbered(n):
    """연습용 커밋 번호. 진짜 저장소의 것이 아니다."""
    return hashlib.sha256(f"practice {n}".encode()).hexdigest()[:40]


def sample_git():
    rows = [(numbered(n), "한소담", "sodam@tools.example", f"2029-01-{n + 2:02d}T10:{n * 3:02d}:00+09:00", "G SHA256:sodam-laptop", f"화면 {n + 1} 고침", [f"M\tsrc/page{n % 4}.py"]) for n in range(14)]
    rows += [
        (numbered(20), "한소담", "sodam@too1s.example", "2029-01-17T03:12:00+09:00", "N ", "docs: fix typo", ["M\tREADME.md", "M\t.github/workflows/release.yml"]),
        (numbered(21), "한소담", "sodam@tools.example", "2029-01-17T03:20:00+09:00", "N ", "시험 자료 더함", ["A\ttests/files/broken.xz", "M\tconfigure.ac"]),
    ]
    return f"From https://git.example/tools/upload\n t [tag update]      v3         -> v3\n + {numbered(13)[:7]}...{numbered(21)[:7]} main       -> origin/main  (forced update)\n" + written(rows)


def register(app):
    @app.route("/logs/git", methods=["GET", "POST"])
    def git_log():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_git(sample_git())
                elif upload and upload.filename:
                    looked = look_git(unpack(upload.read()))
                else:
                    looked = look_git(request.form.get("text", ""))
            except ValueError as exc:
                error = str(exc)
        if looked and request.form.get("format") == "txt":
            return Response(as_text(looked), content_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=git-report.txt"})
        return render_template("git_log.html", looked=looked, error=error, command=COMMAND)
