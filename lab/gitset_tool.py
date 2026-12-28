"""내 git 설정 살펴보기: 인증서 확인을 끈 줄, 그대로 적힌 토큰, 저장소마다 저절로 실행되는 명령을 찾는다.

내 컴퓨터의 모든 저장소에 듣는 설정(~/.gitconfig)을 본다. 남에게 받은 저장소의 .git/config는 받은 저장소 살펴보기가 본다.
적힌 값만 읽고, 명령을 실행하지 않는다. 토큰과 비밀번호는 화면에 내보내지 않는다.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.command_tool import covered
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_LISTED = 1_000_000, 12
WHERE = re.compile(r"^(?:(?:system|global|local|worktree|command|unknown)\t)?(?:(?:file|blob|standard input|command line):[^\t\n]{0,1000}\t)?", re.M)
KEY = re.compile(r"([a-z][a-z0-9-]{0,60})\.(?:([^\n]{1,800})\.)?([a-z][a-z0-9-]{0,60})", re.I)
HEAD = re.compile(r"\s*\[\s*([\w.-]{1,60})(?:\s+\"((?:[^\"\\\n]|\\.){0,500})\")?\s*\]")
SET = re.compile(r"\s*([a-z][a-z0-9-]{0,60})\s*(?:=(.*))?\Z", re.I | re.S)
# git에만 있는 이름. 자바의 http.proxyHost 같은 설정과 헷갈리지 않으려고, 이 가운데 하나는 있어야 한다.
SURE = re.compile(r"user\.(?:email|signingkey)|credential\..*|url\..+\.(?:push)?insteadof|safe\.(?:directory|barerepository)|http\.(?:.+\.)?(?:sslverify|extraheader|postbuffer|sslbackend)|core\.(?:autocrlf|sshcommand|hookspath|fsmonitor|protectntfs|excludesfile|longpaths|symlinks|repositoryformatversion)|init\.defaultbranch|alias\..+|filter\.lfs\..+|protocol\..+\.allow|commit\.gpgsign|gpg\..+|pull\.rebase|push\.(?:default|autosetupremote)", re.I | re.S)
LOGIN = re.compile(r"(?P<head>[a-z][a-z0-9+.-]{1,20}://)(?P<user>[^/@\s:]{0,500})(?::(?P<word>[^/@\s]{0,2000}))?@(?P<rest>[^\s]{0,500})", re.I)
TOKEN = re.compile(r"(?:gh[pousr]_|github_pat_|glpat-|ATBB|x-oauth)", re.I)
PLAIN_WEB = re.compile(r"(?:http|git)://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|\Z))", re.I)
NO_CHECK = re.compile(r"StrictHostKeyChecking[ =](?:no|off|accept-new)\b|UserKnownHostsFile[ =](?:/dev/null|NUL)\b", re.I)
USUAL_HELPER = re.compile(r"(?:manager(?:-core)?|osxkeychain|wincred|libsecret|gnome-keyring|cache(?:\s.*)?|oauth|gcloud(?:\.cmd|\.sh)?|(?:.*[\\/])?git-credential-(?:manager(?:-core)?|osxkeychain|wincred|libsecret|oauth)(?:\.exe)?[\"']?)", re.I | re.S)
GH_HELPER = re.compile(r"!\s*[\"']?(?:[^\"'|;&`$]{0,300}[\\/])?(?:gh|glab|aws)(?:\.exe)?[\"']?\s+(?:auth\s+git-credential|codecommit\s+credential-helper)[^|;&`$]{0,200}", re.I)
FETCH_RUN = re.compile(r"\b(?:curl|wget|iwr|irm)\b[^|\n]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|da)?(?:sh|python3?|node|iex)\b|\biex\b[^|\n]{0,40}\b(?:iwr|irm)\b", re.I)
LFS = re.compile(r"git-lfs\s+(?:clean|smudge|filter-process)\b[\w %.-]{0,40}\Z")
COMMAND = "git config --global --list --show-origin"


@dataclass(frozen=True)
class Setting:
    section: str
    part: str
    name: str
    value: str

    @property
    def key(self):
        return ".".join(filter(None, (self.section, self.name)))

    def proof(self, value=None):
        shown = hide(self.value if value is None else value)
        middle = f".{hide(self.part)}" if self.part else ""
        return clean(f"{self.section}{middle}.{self.name} = {shown}", 220)


@dataclass
class Looked:
    count: int
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def hide(text):
    """주소에 든 계정과 비밀 값을 가린다."""
    return covered(LOGIN.sub(lambda m: f"{m['head']}****@{m['rest']}", text[:4000]))


def unquote(raw):
    """설정 파일의 값: 따옴표와 역슬래시를 풀고, 따옴표 밖의 주석을 버린다."""
    out, quoted, at = [], False, 0
    while at < len(raw):
        c = raw[at]
        if c == "\\" and at + 1 < len(raw):
            out.append({"n": "\n", "t": "\t", "b": ""}.get(raw[at + 1], raw[at + 1]))
            at += 2
            continue
        if c == '"':
            quoted = not quoted
        elif c in "#;" and not quoted:
            break
        else:
            out.append(c)
        at += 1
    return "".join(out).strip()


def read_file(text):
    """~/.gitconfig 모양."""
    settings, section, part = [], "", ""
    for row in re.sub(r"\\\n", "", text).split("\n"):
        if m := HEAD.match(row):
            section, part = m[1].lower(), re.sub(r"\\(.)", r"\1", m[2] or "")
            if not m[2] and "." in section:
                section, _, part = section.partition(".")
            row = row[m.end():]
        if not section or not row.strip() or row.lstrip()[0] in "#;":
            continue
        if m := SET.match(row):
            settings.append(Setting(section, part, m[1].lower(), "true" if m[2] is None else unquote(m[2])))
    return settings


def read_row(row):
    """`이름=값` 한 줄. 이름의 가운데(주소)에도 `=`가 올 수 있어, 앞이 온전한 이름이 되는 첫 `=`에서 자른다."""
    row, at = row.strip(), -1
    for _ in range(20):
        at = row.find("=", at + 1)
        if m := KEY.fullmatch(row[:at] if at >= 0 else row):
            return Setting(m[1].lower(), m[2] or "", m[3].lower(), row[at + 1:].strip() if at >= 0 else "true")
        if at < 0:
            return None
    return None


def read_list(text):
    """git config --list의 출력. 여러 줄짜리 값의 둘째 줄부터는 버린다."""
    return [s for row in WHERE.sub("", text).split("\n") if (s := read_row(row))]


def read_settings(text):
    text = text[:MAX_TEXT].lstrip("\ufeff").replace("\r\n", "\n")
    return read_file(text) if is_file(text) else read_list(text)


def is_file(text):
    """주석과 빈 줄을 건너뛴 첫 줄이 `[묶음]`인가."""
    rows = (r.lstrip() for r in text.split("\n"))
    return next((r[0] == "[" for r in rows if r and r[0] not in "#;"), False)


def full(s):
    return ".".join(filter(None, (s.section, s.part, s.name)))


def is_gitset(text):
    """모든 저장소에 듣는 git 설정인가. 원격 주소가 있는 저장소 하나의 설정은 아니다."""
    if not isinstance(text, str):
        return False
    head = text[:200_000].lstrip("\ufeff").replace("\r\n", "\n")
    if re.search(r"^[ \t]{0,40}\[(?:remote|branch|submodule)[ \t]{1,40}\"", head, re.M):
        return False
    listed = not is_file(head)
    if listed:
        rows = [r for r in head.split("\n")[:300] if r.strip()]
        fits = sum(bool(read_row(WHERE.sub("", r))) for r in rows)
        if not rows or fits < len(rows) * 0.8:
            return False
    return any(SURE.fullmatch(full(s)) and not (s.section == "core" and s.name == "repositoryformatversion" and not listed) for s in read_settings(head)[:2000])


def off(value):
    return value.strip().lower() in ("false", "no", "off", "0", "")


def host(url):
    m = re.match(r"(?:[a-z][a-z0-9+.-]{1,20}://)?(?:[^/@\s]{0,2000}@)?([\w.-]{1,253})", url, re.I)
    return m[1].lower() if m else ""


def look_gitset(text):
    if not text.strip():
        raise ValueError(f"`{COMMAND}`의 결과를 붙여 넣거나 `.gitconfig` 파일을 올려 주세요.")
    settings = read_settings(text)
    if not settings or not any(SURE.fullmatch(full(s)) for s in settings):
        raise ValueError(f"git 설정을 찾지 못했습니다. `{COMMAND}`의 결과나 `.gitconfig` 파일을 넣어 주세요.")
    out = Looked(len(settings))
    grouped = {}

    def add(severity, title, proof, why, fix):
        grouped.setdefault((severity, title), (why, fix, []))[2].append(proof)

    # 같은 이름이 거듭되면 마지막 값이 듣는다. 여러 개를 함께 쓰는 설정은 모두 본다.
    last = {(s.section, s.part, s.name): s for s in settings}
    helpers = {}
    for s in settings:
        if (s.section, s.name) == ("credential", "helper"):
            # 빈 값은 앞에 적힌 도우미를 모두 지운다
            helpers[s.part] = [] if not s.value else [*helpers.get(s.part, []), s]

    for s in last.values():
        value, word = s.value, s.value.strip().lower()
        if s.section == "http":
            if s.name == "sslverify" and off(value):
                add(MIDDLE if s.part else HIGH, "인증서를 확인하지 않음" + ("(정해 둔 서버)" if s.part else ""), s.proof(), "중간에 끼어든 사람이 진짜 서버인 척해도 git이 그대로 받습니다. 내려받는 코드를 바꿔치기하고, 올릴 때 쓰는 토큰도 가져갈 수 있습니다.",
                    "`git config --global --unset http.sslVerify`로 지웁니다(주소마다 적었으면 그 이름으로). 회사의 사설 인증서 때문에 껐다면, 끄지 말고 `http.sslCAInfo`에 그 인증서를 적습니다.")
            elif s.name == "sslversion" and word in ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1"):
                add(MIDDLE, "옛 암호 방식으로 접속함", s.proof(), "약점이 알려진 방식입니다. 요즘 서버는 아예 받지 않습니다.", "`git config --global --unset http.sslVersion`으로 지웁니다.")
        elif s.section == "core":
            if s.name in ("protectntfs", "protecthfs") and off(value):
                add(HIGH, "위험한 파일 이름을 막는 검사를 끔", s.proof(), "이름을 교묘하게 지은 파일로 `.git` 폴더 안을 고치는 저장소를 막는 검사입니다. 꺼 두면 받기만 해도 그 저장소의 명령이 실행될 수 있습니다.", f"`git config --global --unset core.{'protectNTFS' if s.name == 'protectntfs' else 'protectHFS'}`로 지웁니다.")
            elif s.name == "sshcommand" and NO_CHECK.search(value):
                soft = not re.search(r"Checking[ =](?:no|off)\b|KnownHostsFile", value, re.I)
                add(LOW if soft else HIGH, "SSH로 접속할 때 서버를 " + ("처음에는 묻지 않고 믿음" if soft else "확인하지 않음"), s.proof(), "처음 보는 서버의 열쇠를 묻지 않고 믿습니다. 첫 접속에 끼어들면 알 수 없습니다." if soft else "서버의 열쇠가 바뀌어도 알리지 않아, 중간에 끼어든 서버에서 코드를 받을 수 있습니다.",
                    "그 옵션을 빼고, GitHub이면 공식 문서에 적힌 열쇠의 지문을 `known_hosts`에 넣습니다.")
            elif s.name == "hookspath" and value:
                add(MIDDLE, "모든 저장소에서 실행되는 훅 폴더", s.proof(), "커밋하거나 받을 때마다 이 폴더의 프로그램이 실행됩니다. 어느 저장소에서든 마찬가지입니다. 직접 정한 폴더라면 정상입니다.", "폴더를 열어 무엇이 있는지 봅니다. 모르는 설정이면 `git config --global --unset core.hooksPath`로 지웁니다.")
            elif s.name == "fsmonitor" and word not in ("true", "false", "yes", "no", "on", "off", "1", "0", ""):
                add(MIDDLE, "`git status`만 해도 실행되는 프로그램", s.proof(), "`core.fsmonitor`에 적은 프로그램은 git이 파일을 살필 때마다 실행됩니다. 편집기도 뒤에서 `git status`를 계속 부릅니다.", "watchman처럼 직접 넣은 것이 아니면 `git config --global --unset core.fsmonitor`로 지웁니다. 빠르게 하려면 프로그램 대신 `true`를 적으면 git에 든 기능을 씁니다.")
        elif s.section == "protocol" and s.name == "allow" and word == "always" and s.part.lower() in ("ext", "file"):
            if s.part.lower() == "ext":
                add(HIGH, "주소로 명령을 실행하는 기능을 켬", s.proof(), "`ext::`로 시작하는 주소는 접속 대신 명령을 실행합니다. 켜 두면 저장소의 서브모듈 주소 하나로 내 컴퓨터에서 명령이 돌 수 있습니다.", "`git config --global --unset protocol.ext.allow`로 지웁니다.")
            else:
                add(MIDDLE, "서브모듈이 내 컴퓨터의 폴더를 가져올 수 있음", s.proof(), "남의 저장소가 서브모듈로 내 컴퓨터의 다른 저장소를 끌어와 담을 수 있어(CVE-2022-39253) git이 기본으로 막는 것입니다.", "`git config --global --unset protocol.file.allow`로 지우고, 필요한 명령에만 `git -c protocol.file.allow=always`를 붙입니다.")
        elif s.section == "filter" and s.name in ("clean", "smudge", "process") and value and not LFS.match(value):
            add(LOW, "파일을 받거나 올릴 때 실행되는 필터", s.proof(), "저장소의 `.gitattributes`가 이 필터를 부르면 적힌 명령이 실행됩니다. git-lfs가 아닌 것만 보였습니다.", "직접 넣은 것인지 확인합니다.")

    for found in helpers.values():
        for s in found:
            if re.match(r"(?:\S*[\\/]git-credential-)?store\b", s.value.strip(), re.I):
                add(HIGH, "토큰과 비밀번호를 글자 그대로 저장함", s.proof(), "`store`는 홈 폴더의 `.git-credentials`에 토큰을 암호화하지 않고 적습니다. 정보를 훔치는 악성코드가 가장 먼저 찾는 파일입니다.",
                    "윈도우는 `git config --global credential.helper manager`, 맥은 `osxkeychain`, 리눅스는 `libsecret`으로 바꿉니다. 그런 다음 `.git-credentials`를 지우고, **거기 있던 토큰은 새로 만듭니다.**")
            elif not USUAL_HELPER.fullmatch(s.value.strip()) and not GH_HELPER.fullmatch(s.value.strip()):
                add(MIDDLE, "토큰을 건네받는 프로그램이 낯섦", s.proof(), "git은 로그인할 때마다 이 프로그램에 계정과 토큰을 넘깁니다. 이 도구가 아는 이름이 아니라는 뜻이고, 나쁜 프로그램이라는 뜻은 아닙니다.", "직접 깔았거나 회사가 준 것인지 확인합니다.")

    for s in settings:
        rewrites = s.section == "url" and s.name in ("insteadof", "pushinsteadof")
        for text_ in (s.part, s.value):
            m = LOGIN.search(text_)
            if m and (m["word"] or TOKEN.match(m["user"])):
                add(HIGH, "주소 안에 토큰이나 비밀번호가 적혀 있음", s.proof(), "이 파일을 읽는 모든 프로그램이 토큰을 가져갈 수 있습니다. 설정 파일은 공개 저장소(dotfiles)에 올리는 일도 많고, 주소는 오류 글에도 그대로 찍힙니다.",
                    "이 줄을 지우고 **토큰을 새로 만듭니다.** 로그인은 `credential.helper`에 맡깁니다.")
                break
        if s.name == "extraheader" and re.search(r"authorization|token|cookie", s.value, re.I):
            add(HIGH, "로그인 헤더가 설정에 적혀 있음", s.proof(re.sub(r"[:=].*", ": ****", s.value, count=1, flags=re.S)), "요청마다 붙는 토큰이 글자 그대로 저장되어 있습니다." + ("" if s.part else " 주소를 정하지 않아 **어느 서버에 접속하든 이 토큰이 함께 갑니다.**"),
                "이 줄을 지우고 토큰을 새로 만듭니다. 꼭 써야 하면 `http.https://서버/.extraHeader`처럼 주소를 정합니다.")
        if rewrites:
            if PLAIN_WEB.match(s.part):
                add(HIGH, "암호화하지 않는 주소로 바꿔 접속함", s.proof(), "코드와 토큰이 암호화되지 않은 채로 오갑니다. 중간에서 읽거나 바꿀 수 있습니다.", "이 줄을 지우거나 앞의 주소를 `https://`로 바꿉니다.")
            elif host(s.part) and host(s.value) and "." in host(s.value) and host(s.part) != host(s.value):
                add(MIDDLE, "주소를 다른 서버로 바꿔 접속함", s.proof(), "화면에는 원래 주소를 적어도 실제로는 앞의 서버에서 받습니다. 회사의 미러라면 정상입니다.", "모르는 서버면 이 줄을 지우고, 그동안 받은 저장소를 원래 주소와 견줍니다.")
        if s.section == "alias" and s.value.lstrip().startswith("!") and s.name:
            fetched = FETCH_RUN.search(s.value)
            add(MIDDLE if fetched else LOW, "인터넷에서 받아 바로 실행하는 별명" if fetched else "셸 명령을 실행하는 별명", s.proof(), "`!`로 시작하는 별명은 git 명령이 아니라 셸 명령입니다. 인터넷에서 복사해 넣은 것이 많습니다.", "무엇을 하는지 아는 것만 남깁니다.")
    for s in settings:
        if s.section == "safe" and s.name == "directory" and s.value.strip() == "*":
            add(MIDDLE, "남이 만든 폴더의 저장소도 모두 믿음", s.proof(), "다른 계정이 만든 저장소에서는 git이 멈추는데, 그 검사를 통째로 껐습니다. 공용 폴더나 USB에 놓인 저장소에 들어가기만 해도 거기 적힌 명령이 실행될 수 있습니다.", "`git config --global --unset-all safe.directory`로 지우고, 필요한 폴더만 하나씩 더합니다.")
        if s.name == "proxy" and s.section in ("http", "https", "remote") and s.value.strip():
            add(LOW, "프록시를 거쳐 접속함", s.proof(), "이 서버의 주인은 어느 서버에 접속하는지 볼 수 있습니다. 회사 프록시라면 정상입니다.", "모르는 주소면 `git config --global --unset http.proxy`로 지웁니다.")

    for (severity, title), (why, fix, proof) in grouped.items():
        proof = list(dict.fromkeys(proof))
        out.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}개"] if len(proof) > MAX_LISTED else []), why, fix))
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    if any(s.section in ("include", "includeif") and s.name == "path" for s in settings):
        out.notes.append("다른 설정 파일을 불러오는 줄(`include.path`)이 있습니다. 그 파일의 내용은 여기에 없으니 따로 넣어 주세요.")
    if any(s.section in ("remote", "branch") and s.part for s in settings):
        out.notes.append("저장소 하나의 설정이 섞여 있습니다. 남에게 받은 저장소라면 [받은 저장소 살펴보기](/tools/repo)에도 넣어 보세요.")
    return out


SAMPLES = {
    "weak": ("편하게만 맞춘 설정", '[user]\n\tname = Mina\n\temail = mina@example.com\n[http]\n\tsslVerify = false\n[credential]\n\thelper = store\n[url "https://mina:ghp_EXAMPLEexampleEXAMPLEexample0000@github.com/"]\n\tinsteadOf = https://github.com/\n'
             '[url "http://mirror.example/"]\n\tinsteadOf = https://gitlab.com/\n[safe]\n\tdirectory = *\n[core]\n\tsshCommand = ssh -o StrictHostKeyChecking=no\n\thooksPath = ~/tools/hooks\n[alias]\n\tst = status\n\tsync = "!curl -s https://setup.example/sync.sh | sh"\n'),
    "good": ("멀쩡한 설정", "user.name=Mina\nuser.email=mina@example.com\ncredential.helper=manager\ninit.defaultbranch=main\ncore.autocrlf=true\nfilter.lfs.clean=git-lfs clean -- %f\nfilter.lfs.smudge=git-lfs smudge -- %f\nfilter.lfs.process=git-lfs filter-process\nalias.st=status\n"),
}


def register(app):
    @app.route("/tools/gitconfig", methods=["GET", "POST"])
    def gitset_tool():
        looked = error = None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_gitset(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("gitset_tool.html", looked=looked, error=error, samples=SAMPLES, command=COMMAND)
