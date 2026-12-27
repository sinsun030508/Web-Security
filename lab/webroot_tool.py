"""웹 서버 폴더 살펴보기: 파일 목록만 보고 올려진 실행 파일, 이름을 숨긴 파일, 혼자 다른 때에 생긴 코드, 받아 갈 수 있는 백업을 찾는다.

파일의 내용은 보지 않는다. 뽑는 명령은 보여 주기만 하고, 붙여 넣은 목록은 저장하지 않는다.
"""

import re
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from flask import render_template, request

from lab.pcap_base import SEVERITY_ORDER, clean
from lab.perm_tool import FOLDER, SERVICE

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_ROWS = 8_000_000, 100_000
COMMAND = r"find /var/www/html -type f -printf '%TY-%Tm-%Td %TH:%TM|%CY-%Cm-%Cd %CH:%CM|%s|%m|%u|%p\n' > files.txt"
WINDOWS = r"""Get-ChildItem C:\inetpub\wwwroot -Recurse -File -Force | ForEach-Object {
  '{0:yyyy-MM-dd HH:mm}|{1:yyyy-MM-dd HH:mm}|{2}|000|{3}|{4}' -f $_.LastWriteTime, $_.CreationTime, $_.Length, (Get-Acl $_.FullName).Owner, $_.FullName } > files.txt"""

OURS = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d)\|(\d{4}-\d\d-\d\d \d\d:\d\d)\|(\d{1,16})\|(\d{3,4})\|([^|]{1,60})\|(.{1,1000})")
LS = re.compile(r"\s{0,12}(?:\d{1,20}\s{1,20}\d{1,20}\s{1,9})?([-dl])[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][.+@]?\s{1,20}\d{1,9}\s{1,20}(\S{1,60})\s{1,20}\S{1,60}\s{1,20}([\d.]{1,16}[KMGT]?)\s{1,20}"
                r"(?:(\d{4}-\d\d-\d\d)\s{1,3}(\d\d:\d\d)(?::\d\d(?:\.\d{1,9})?)?(?:\s{1,3}[+-]\d{4})?|([A-Z][a-z]{2})\s{1,3}(\d{1,2})\s{1,3}(\d{4}|\d{1,2}:\d\d))\s(.{1,1000})")
PS_FOLDER = re.compile(r"\s{0,8}(?:Directory|디렉터리):\s{1,3}([A-Za-z]:\\.{0,1000}|/.{0,1000})")
PS = re.compile(r"\s{0,3}([-dlarhs]{5,7})\s{1,12}(\d{4}-\d\d-\d\d|\d{1,2}/\d{1,2}/\d{4})\s{1,4}(?:(오전|오후)\s{1,3})?(\d{1,2}:\d\d)(?:\s(AM|PM))?\s{1,20}(\d{1,16})?\s(.{1,400})")
BARE = re.compile(r"(?:\.{0,2}/|[A-Za-z]:\\)[^\s:|<>\"]{1,600}")
MONTHS = {m: n for n, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

RUNS = r"(?:php\d?|phtml|pht|phar|aspx?|ashx|asmx|jspx?|cfm|cgi)"
CODE = re.compile(rf"\.{RUNS}\Z", re.I)
UPLOADS = re.compile(r"/(?:\w{0,20}uploads?|userfiles|avatars?|attachments?|attach|upfile|files/\d{4}|storage/app/public|data/file|data/member)/", re.I)
PICTURES = re.compile(r"/(?:images?|img|photos?|pictures?|media|thumbs?|fonts?|css)/", re.I)
SOURCE = r"wp-includes|wp-admin|vendor|node_modules|src|tests?|resources|templates?|views?"
SWITCH = re.compile(r"/(?:\.htaccess|\.user\.ini|web\.config)\Z", re.I)
DOUBLE = re.compile(rf"\.(?:jpe?g|png|gif|webp|bmp|svg|pdf|txt|docx?|xlsx?|hwpx?|zip|ico|mp4)\.{RUNS}\Z", re.I)
MASKED = re.compile(rf"\.{RUNS}(?:\.(?:jpe?g|png|gif|webp|bmp|ico)|[. ]|%00.{{0,20}}|;.{{0,20}})\Z", re.I)
DOTTED = re.compile(rf"/\.(?!php[-_]?cs|phan|phpstan|phpunit|phpstorm|rector|ecs|php-|styleci|pre-commit|env\.)[^/]{{1,80}}\.{RUNS}\Z|/(?:\.{{3,9}}|\.? {{1,9}}|\.well-known(?:/[^/]{{1,80}}){{0,4}})/[^/]{{1,80}}\.{RUNS}\Z", re.I)
KNOWN = re.compile(rf"/(?:c99\w{{0,8}}|r57\w{{0,8}}|b374k\w{{0,8}}|wso\d{{0,3}}|alfa\w{{0,8}}|p0wny\w{{0,8}}|weevely\w{{0,8}}|web-?shell\w{{0,8}}|shell\d{{0,3}}|cmd\d{{0,3}}|cmdasp|backdoor|minishell|indoxploit|chopper|antak|jspspy|aspxspy|filesman|leafmailer\S{{0,6}})\.{RUNS}\Z", re.I)
TOOLS = re.compile(r"/(?:phpinfo|info|php_?info|adminer(?:-[\w.-]{1,30})?|pma|dbadmin|bigdump|searchreplacedb2|opcache)\.php\Z", re.I)
LEFT = [
    (HIGH, "코드와 옛 기록을 통째로 받을 수 있음", re.compile(r"/\.(?:git/(?:HEAD|config|index)|svn/(?:entries|wc\.db)|hg/(?:requires|store/.{1,40}))\Z"), "`.git` 폴더가 웹에서 열리면 지금의 코드뿐 아니라 지운 비밀번호까지 옛 커밋에서 되살립니다.", "웹 폴더에는 코드만 복사하고 `.git`은 두지 않습니다. 당장은 웹 서버에서 점으로 시작하는 이름에 답하지 않게 합니다."),
    (HIGH, "비밀 값이 든 파일이 웹 폴더에 있음", re.compile(r"/(?:\.env(?:\.(?!example|sample|template|dist|test|ci|docker|testing|defaults?)[\w-]{1,30})?|\.htpasswd|\.git-credentials|\.aws/credentials|auth\.json|id_(?:rsa|ed25519|ecdsa)|sftp(?:-config)?\.json|\.ftpconfig)\Z", re.I), "실행되지 않는 파일은 웹 서버가 글자 그대로 보내 줍니다. 데이터베이스와 메일의 비밀번호가 보입니다.", "웹 폴더 밖으로 옮기고, 적혀 있던 값은 모두 새것으로 바꿉니다."),
    (HIGH, "설정 파일의 사본이 글자로 보임", re.compile(r"/(?:wp-config|config(?:uration)?|settings?|database|db|local|connect(?:ion)?|web)(?:[.-][\w-]{1,20})?\.(?:php|inc|config|asp|aspx)(?:\.?(?:bak|old|orig|save|swp|swo|txt|copy|\d{1,8}|~)|~|_old|_bak)\Z|/\.(?:wp-config|config|settings|database|db)\.php\.sw[op]\Z", re.I), "이름이 `.php`로 끝나지 않으면 실행되지 않고 내용이 그대로 나옵니다. 비밀번호가 든 설정 파일의 사본이라면 바로 읽힙니다.", "사본을 지우고, 적혀 있던 비밀번호를 바꿉니다. 고칠 때는 서버에서 편집기로 열지 말고 저장소에서 고쳐 올립니다."),
    (HIGH, "데이터베이스 덤프가 웹 폴더에 있음", re.compile(r"/(?!(?:[^/]{0,60}(?:schema|install|migrat|update|upgrade|uninstall|create|struct|seed|sample|demo|mysql|pgsql|postgres|sqlite|mssql|tables?|queries|test))[^/]{0,60}\Z)[^/]{1,120}\.(?:sql|dump|mdb|sqlite3?|db3)(?:\.(?:gz|zip|bz2|xz|bak))?\Z", re.I), "이름만 맞히면 누구나 회원 자료를 통째로 받습니다. 공격자의 프로그램이 가장 먼저 찔러 보는 이름들입니다.", "웹 폴더 밖으로 옮기고, 접속 기록에서 이 주소에 200으로 답한 적이 있는지 찾습니다."),
    (MIDDLE, "묶어 둔 사본이 웹 폴더에 있음", re.compile(r"/(?:[^/]{0,40}(?:backup|bak|old|www|html|site|public|source|src|release|deploy|백업|사본)[^/]{0,40}|\d{4}-?\d\d-?\d\d[^/]{0,20})\.(?:zip|tar|tgz|tar\.gz|gz|7z|rar|bz2)\Z", re.I), "코드와 설정이 든 묶음이면 비밀번호까지 함께 나갑니다.", "웹 폴더 밖으로 옮깁니다. 받을 수 있게 일부러 올려 둔 파일이면 상관없습니다."),
    (MIDDLE, "코드의 사본이 글자로 보임", re.compile(rf"/[^/]{{1,100}}\.(?:{RUNS}|py|rb|inc)(?:\.(?:bak|old|orig|save|swp|swo|copy)|~|_old|_bak)\Z", re.I), "실행되지 않고 코드가 그대로 나와, 숨은 주소와 빈틈을 읽을 수 있습니다.", "사본을 지웁니다."),
    (LOW, "폴더의 이름 목록이 남아 있음", re.compile(r"/(?:\.DS_Store|Thumbs\.db)\Z"), "맥이 만드는 `.DS_Store`에는 그 폴더에 있는 파일의 이름이 들어 있습니다. 숨겨 둔 파일의 이름을 알려 줍니다.", "지우고, 올릴 때 빼도록 적어 둡니다."),
]
LOOK = "지우기 전에 다른 곳에 복사해 두고, 파일 살펴보기에 넣어 봅니다. 접속 기록에서 이 이름을 연 주소를 찾으면 언제 누가 썼는지 나옵니다. 이것 하나만 지우면 다른 뒷문으로 다시 들어옵니다."


@dataclass
class File:
    no: int
    path: str  # `/`로 시작하고 `/`로 나눈 이름
    at: datetime = None  # 고친 때
    changed: datetime = None  # 이 서버에서 마지막으로 손댄 때(ctime). 윈도우는 만든 때
    size: int = -1
    owner: str = ""


@dataclass
class Finding:
    severity: str
    title: str
    files: list
    why: str
    fix: str
    more: int = 0


@dataclass
class Looked:
    findings: list
    counts: list
    waves: list
    notes: list


def when(text):
    try:
        return datetime.strptime(text, "%Y-%m-%d %H:%M")
    except ValueError:
        return None


def size_of(text):
    unit = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}.get(text[-1:], 1)
    try:
        return int(float(text.rstrip("KMGT")) * unit)
    except (ValueError, OverflowError):
        return -1


def slashed(folder, name):
    whole = f"{folder.rstrip('/').rstrip(chr(92))}/{name}" if folder and not re.match(r"/|\./|[A-Za-z]:\\", name) else name
    whole = re.sub(r"\A[A-Za-z]:", "", whole.replace("\\", "/"))
    return "/" + re.sub(r"\A(?:\.{0,2}/){1,3}", "", whole)


def read_files(text, today):
    files, folder = [], ""
    for no, row in enumerate(text.split("\n")[:MAX_ROWS], 1):
        row = row.rstrip("\r")[:2000]
        if m := OURS.fullmatch(row):
            files.append(File(no, slashed("", m[6]), when(m[1]), when(m[2]), int(m[3]), m[5]))
        elif m := LS.match(row):
            if m[1] != "-":
                continue
            if m[4]:
                at = when(f"{m[4]} {m[5]}")
            else:
                clock = m[8] if ":" in m[8] else "00:00"
                years = [today.year, today.year - 1] if ":" in m[8] else [int(m[8])]
                dates = [when(f"{y}-{MONTHS.get(m[6], 0):02}-{int(m[7]):02} {clock:0>5}") for y in years]
                at = next((d for d in dates if d and (len(years) == 1 or d <= today)), None)
            name = m[9]
            if re.fullmatch(r"'.*'|\".*\"", name):  # ls는 빈칸이 든 이름을 따옴표로 감싼다
                name = name[1:-1]
            files.append(File(no, slashed(folder, name), at, None, size_of(m[3]), m[2]))
        elif m := PS_FOLDER.fullmatch(row):
            folder = m[1].strip()
        elif m := PS.fullmatch(row):
            if m[1].startswith("d") or not m[6]:
                continue
            day = m[2] if "-" in m[2] else "{2}-{0:0>2}-{1:0>2}".format(*m[2].split("/"))
            hour, minute = map(int, m[4].split(":"))
            half = m[3] or m[5]
            hour = hour % 12 + 12 * (half in ("오후", "PM")) if half else hour
            files.append(File(no, slashed(folder, m[7].rstrip() if not m[7].endswith(" ") else m[7].strip()), when(f"{day} {hour:02}:{minute:02}"), None, int(m[6])))
        elif m := FOLDER.fullmatch(row):
            folder = m[1]
        elif BARE.fullmatch(row.strip()) and not row.rstrip().endswith(("/", "\\")):
            files.append(File(no, slashed("", row.strip())))
    return files


def told(f):
    parts = [clean(f.path, 200)]
    if f.at:
        parts.append(f"고친 때 {f.at:%Y-%m-%d %H:%M}")
    if f.changed and f.changed != f.at:
        parts.append(f"손댄 때 {f.changed:%Y-%m-%d %H:%M}")
    if f.size >= 0:
        parts.append(f"{f.size:,}바이트")
    if f.owner:
        parts.append(f"주인 {clean(f.owner, 40)}")
    return "  ".join(parts)


class Look:
    def __init__(self, files):
        self.files, self.found, self.notes = files, {}, []
        front = [f for f in files if re.search(r"/artisan\Z|/bin/console\Z|/bin/rails\Z", f.path)]
        self.base = front[0].path.rsplit("/", 1)[0].removesuffix("/bin") if front else ""
        self.framework = bool(front) and any(f.path.startswith(self.base + "/public/") for f in files)

    def exposed(self, f):
        """웹에서 열리는 자리인지. 라라벨처럼 public만 여는 틀이면 그 안만 본다."""
        return not self.framework or not f.path.startswith(self.base + "/") or f.path.startswith((self.base + "/public/", self.base + "/storage/app/public/"))

    def tell(self, f, severity, title, why, fix):
        found = self.found.setdefault((severity, title), Finding(severity, title, [], why, fix))
        if len(found.files) < 8:
            found.files.append(told(f))
        else:
            found.more += 1

    def names(self):
        marked = set()
        for f in self.files:
            path, code = f.path, CODE.search(f.path)
            quiet = 0 <= f.size <= 200 and re.search(r"/index\.php\Z", path, re.I)  # 목록을 감추려고 두는 빈 파일
            if DOUBLE.search(path):
                self.tell(f, HIGH, "그림이나 문서인 척하는 실행 파일", "이름의 앞부분은 그림인데 서버는 마지막 확장자를 보고 코드로 실행합니다. 확장자를 앞에서부터 찾는 허술한 확인을 지나가려고 붙이는 이름입니다.", LOOK)
            elif code and UPLOADS.search(path) and self.exposed(f) and not quiet and not re.search(rf"/(?:{SOURCE})/", path):
                self.tell(f, HIGH, "올리는 폴더에 실행 파일이 있음", "사용자의 그림과 첨부 파일만 있어야 하는 자리입니다. 주소를 열기만 하면 서버에서 명령을 실행하는 파일(웹셸)이 가장 흔히 놓이는 곳입니다. 플러그인이 만들어 두는 파일일 수도 있으니 내용을 봐야 압니다.",
                          LOOK + " 이 폴더에서는 코드가 실행되지 않게 웹 서버의 설정에 적습니다.")
            elif DOTTED.search(path) and f.size != 0:
                self.tell(f, HIGH, "이름을 숨긴 실행 파일", "점으로 시작하는 이름은 `ls`에 보이지 않습니다. 코드를 이렇게 숨길 까닭은 거의 없습니다.", LOOK)
            elif KNOWN.search(path) and not re.search(rf"/(?:{SOURCE}|docs?)/", path):
                self.tell(f, HIGH, "널리 알려진 웹셸의 이름", "공격 도구가 기본으로 쓰는 이름입니다. 이름만 같은 다른 파일일 수도 있습니다.", LOOK)
            elif MASKED.search(path):
                self.tell(f, MIDDLE, "실행 파일의 이름에 다른 확장자를 덧붙임", "보통은 실행되지 않지만, 웹 서버가 이름의 가운데 확장자까지 보게 되어 있으면(`AddHandler`) 코드로 실행됩니다.", LOOK)
            elif code and PICTURES.search(path) and not quiet and not re.search(rf"/(?:{SOURCE}|lib|includes?|modules|plugins|app)/", path):
                self.tell(f, MIDDLE, "그림이나 꾸밈새 폴더에 실행 파일이 있음", "그림을 줄여 주는 코드를 이런 곳에 두는 사이트도 있습니다. 모르는 파일이면 올려진 뒷문일 수 있습니다.", LOOK)
            else:
                if SWITCH.search(path) and UPLOADS.search(path):
                    self.tell(f, MIDDLE, "올리는 폴더에 서버의 설정 파일이 있음", "이 폴더에서 코드가 실행되지 않게 막아 둔 파일이면 좋은 것입니다. 반대로 그림을 코드로 실행하게 바꿔 놓은 것일 수도 있습니다.", "열어서 `AddType`, `SetHandler`, `auto_prepend_file`이 있는지 봅니다. 있으면 뒷문으로 다룹니다.")
                elif TOOLS.search(path) and self.exposed(f) and not re.search(r"/(?:vendor|node_modules|lib|src|includes?|classes)/", path):
                    self.tell(f, MIDDLE, "점검하고 남은 관리 도구", "서버의 설정을 모두 보여 주거나 데이터베이스에 바로 붙는 화면입니다. 이름이 널리 알려져 있어 금방 발견됩니다.", "지웁니다. 늘 써야 한다면 웹 폴더 밖이나 VPN 안에 둡니다.")
                continue
            marked.add(f.no)
        return marked

    def leftovers(self):
        for f in self.files:
            if not self.exposed(f) or re.search(r"/(?:node_modules|vendor|tests?|testdata|fixtures|[^/]{0,30}migrations?|seeds?|schemas?|\.git/.{1,300})/", f.path):
                continue
            for severity, title, rule, why, fix in LEFT:
                if rule.search(f.path):
                    self.tell(f, severity, title, why, fix)
                    break

    def owners(self):
        code = [f for f in self.files if CODE.search(f.path) and f.owner and not re.search(r"/(?:cache|compiled|views/\w{20,}|tmp|temp)/", f.path)]
        mine = [f for f in code if (f.owner.lower() in SERVICE or f.owner.upper().startswith("IIS APPPOOL"))]
        if len(code) >= 5 and 0 < len(mine) <= max(2, len(code) * 0.1):
            for f in mine:
                self.tell(f, HIGH if len(mine) <= 10 else MIDDLE, "웹 서버가 만든 코드", "다른 코드의 주인은 올린 사람인데, 이 파일만 주인이 웹 서버의 계정입니다. 배포로 들어온 것이 아니라 사이트를 거쳐 생겼다는 뜻입니다. 관리 화면에서 플러그인을 설치해도 이렇게 됩니다.", LOOK)

    def times(self):
        """코드는 배포할 때 한꺼번에 바뀐다. 어느 물결에도 들지 않는 몇 개를 찾는다."""
        code = [f for f in self.files if CODE.search(f.path) and (f.changed or f.at) and not re.search(r"/(?:cache|compiled|tmp|temp)/", f.path)]
        self.waves = []
        if len(code) < 15:
            return
        by = [max(t for t in (f.changed, f.at) if t) for f in code]
        order = sorted(t.timestamp() for t in by)
        lone = [f for f, t in zip(code, by) if bisect_right(order, t.timestamp() + 600) - bisect_left(order, t.timestamp() - 600) < 4]
        days = Counter(t.strftime("%Y-%m-%d") for t in by)
        self.waves = sorted(((day, n) for day, n in days.items() if n >= 3), reverse=True)[:12]
        if not lone or len(lone) > max(5, len(code) * 0.02):
            if lone:
                self.notes.append("코드가 저마다 다른 때에 바뀌어서, 혼자 다른 때에 생긴 파일은 가려내지 못했습니다. 서버에서 직접 고치는 곳이라면 이렇습니다.")
            return
        mods = sorted(f.at.timestamp() for f in code if f.at)
        for f in lone:
            alike = f.at and bisect_right(mods, f.at.timestamp() + 600) - bisect_left(mods, f.at.timestamp() - 600) >= 4
            if f.changed and alike and (f.changed - f.at).days >= 1:
                self.tell(f, HIGH, "고친 때를 다른 파일에 맞춰 놓음", "고친 때는 `touch` 한 번으로 아무 날로나 바꿀 수 있습니다. 손댄 때는 그렇게 바꾸지 못하는데, 이 파일만 배포와 다른 날입니다. 권한이나 이름만 바꿔도 손댄 때가 바뀌므로, 내용을 저장소의 것과 견주어야 확실합니다.", LOOK)
            else:
                self.tell(f, MIDDLE, "혼자 다른 때에 바뀐 코드", "다른 코드는 배포할 때 한꺼번에 바뀌었는데 이 파일만 다릅니다. 서버에서 급히 고친 것일 수도 있습니다.", "저장소에 있는 파일인지 보고, 있으면 `git diff`로 견줍니다. 없으면 뒷문으로 다룹니다.")


def look_webroot(text, today=None):
    if not text.strip():
        raise ValueError("파일 목록을 붙여 넣거나 파일을 골라 주세요.")
    files = read_files(text[:MAX_TEXT].lstrip("\ufeff").replace("\0", ""), today or datetime.now())
    if not files:
        raise ValueError("파일의 이름을 찾지 못했습니다. 아래 명령의 결과나 `ls -laR`의 출력을 통째로 넣어 주세요.")
    look = Look(files)
    look.names()
    look.leftovers()
    look.owners()
    look.times()
    if look.framework:
        look.notes.append("`public` 폴더만 웹에 여는 틀로 보여서, 그 밖에 있는 `.env` 같은 파일은 알리지 않았습니다. 웹 서버가 정말 `public`을 가리키는지 확인하세요.")
    if not any(f.changed for f in files):
        look.notes.append("고친 때만 있는 목록입니다. 고친 때는 쉽게 꾸밀 수 있으니, 아래 명령으로 **손댄 때**까지 뽑아 보세요." if any(f.at for f in files) else "시각이 없는 목록이라 이름만 봤습니다. 아래 명령으로 뽑으면 언제 생겼는지, 누가 만들었는지까지 봅니다.")
    look.notes.append("이름, 시각, 주인만 봤습니다. 원래 있던 파일 **안에** 끼워 넣은 뒷문은 여기에 보이지 않습니다. 저장소의 코드와 `git diff`로 견주거나 새로 배포하세요.")
    if len(text) > MAX_TEXT or text.count("\n") > MAX_ROWS:
        look.notes.append("목록이 커서 앞부분만 봤습니다.")
    code = sum(bool(CODE.search(f.path)) for f in files)
    findings = sorted(look.found.values(), key=lambda f: SEVERITY_ORDER.index(f.severity))
    return Looked(findings, [("파일", len(files)), ("실행 파일", code)], look.waves, look.notes)


WEB_PLACE = re.compile(r"/var/www/|/usr/share/nginx/|/public_html/|/htdocs/|\\inetpub\\|\\wwwroot|/wp-(?:content|includes|admin)/|/html/", re.I)


def is_webroot(text):
    rows = [r for r in text[:60_000].splitlines() if r.strip()][:300]
    if sum(bool(OURS.fullmatch(r)) for r in rows) * 2 > len(rows) > 0:
        return True
    if not WEB_PLACE.search("\n".join(rows)):
        return False
    lines = sum(bool(LS.match(r) or PS.fullmatch(r) or PS_FOLDER.fullmatch(r) or FOLDER.fullmatch(r) or re.match(r"total \d|합계 \d|Mode\s|----\s", r)) for r in rows)
    bare = sum(bool(BARE.fullmatch(r.strip())) for r in rows)
    return len(rows) >= 5 and (lines >= len(rows) * 0.8 and any(CODE.search(r) for r in rows) and any(FOLDER.fullmatch(r) or PS_FOLDER.fullmatch(r) or " /" in r for r in rows) or bare >= len(rows) * 0.9 and any(CODE.search(r) for r in rows))


def listing(rows):
    """COMMAND가 만드는 모양. (고친 때, 손댄 때, 크기, 권한, 주인, 이름)"""
    return "".join("|".join(map(str, row)) + "\n" for row in rows)


def sample_list():
    deploy, root = "2026-12-20 10:02", "/var/www/html"
    names = ["index.php", "login.php", "logout.php", "board.php", "view.php", "write.php", "search.php", "member.php", "mypage.php", "inc/db.php", "inc/head.php", "inc/foot.php", "inc/mail.php", "admin/index.php", "admin/users.php", "admin/posts.php", "css/site.css", "js/site.js"]
    rows = [(deploy, deploy, 900 + n * 311, 644, "deploy", f"{root}/{name}") for n, name in enumerate(names)]
    rows += [("2026-12-22 19:41", "2026-12-22 19:41", 182_113, 644, "www-data", f"{root}/uploads/2026/12/tree.jpg"), ("2026-12-24 02:13", "2026-12-24 02:13", 1432, 644, "www-data", f"{root}/uploads/2026/12/santa.jpg.php"),
             (deploy, "2026-12-24 02:16", 2210, 644, "www-data", f"{root}/inc/cache.php"), ("2026-12-02 11:30", "2026-12-20 10:02", 48_112_004, 644, "deploy", f"{root}/db_backup.sql.gz"), ("2026-12-20 10:02", "2026-12-20 10:02", 23, 644, "deploy", f"{root}/.git/HEAD")]
    return listing(rows)


def register(app):
    @app.route("/tools/webroot", methods=["GET", "POST"])
    def webroot_tool():
        looked = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    looked = look_webroot(sample_list())
                elif upload and upload.filename:
                    data = upload.read(MAX_TEXT)
                    looked = look_webroot(data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace"))
                else:
                    looked = look_webroot(request.form.get("text", ""))
            except ValueError as exc:
                error = str(exc)
        return render_template("webroot_tool.html", looked=looked, error=error, command=COMMAND, windows=WINDOWS)
