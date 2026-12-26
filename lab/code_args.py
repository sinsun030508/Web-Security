"""다른 프로그램을 부르면서 비밀 값을 인자로 넘기는 코드를 찾는다. 인자는 실행하는 동안 같은 컴퓨터의 누구나 `ps`로 본다.

셸 스크립트는 code_shell이 따로 본다.
"""

import re

from lab.code_logs import arguments

QUOTE = r"[\"'`]"
PROGRAMS = r"(?:/[\w./-]{1,60}/)?(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|sshpass|curl|redis-cli|mongodump|mongorestore|mongosh|openssl|7z|zip|unzip|docker|podman|helm|ldapsearch)"
CALLS = {
    "python": r"\bsubprocess\s*\.\s*(?:run|Popen|call|check_call|check_output)\s*\(|(?<!\w)Popen\s*\(|\bcreate_subprocess_(?:exec|shell)\s*\(|\bos\s*\.\s*(?:system|popen|exec\w{1,3}|spawn\w{1,3})\s*\(",
    "js": rf"\b(?:execFile|spawn|execa|exec)(?:Sync)?\s*\(|\b\w{{1,40}}\s*\((?=\s*{QUOTE}{PROGRAMS}{QUOTE}\s*,\s*\[)", "php": r"(?<![\w>:])(?:exec|shell_exec|system|passthru|proc_open|popen)\s*\(|\bnew\s+Process\s*\(|\bProcess\s*::\s*(?:run|start)\s*\(",
    "go": r"\bexec\s*\.\s*Command(?:Context)?\s*\(", "java": r"\bnew\s+ProcessBuilder\s*\(|\.\s*exec\s*\(|\bProcessBuilder\s*\(", "kotlin": r"\bProcessBuilder\s*\(|\.\s*exec\s*\(",
    "cs": r"\bProcess\s*\.\s*Start\s*\(|\bnew\s+ProcessStartInfo\s*\(|\bArgumentList\s*\.\s*Add\s*\(|\bArguments\s*=(?!=)", "ruby": r"(?<![\w.])(?:system|exec|spawn)\s*\(|\bOpen3\s*\.\s*\w+\s*\(|\bIO\s*\.\s*popen\s*\(", "rust": r"\bCommand\s*::\s*new\s*\(",
}
LISTS = rf"\[\s*{QUOTE}{PROGRAMS}{QUOTE}\s*,"  # 먼저 목록으로 만들어 두는 것
CALLS = {lang: re.compile(rule + ("|" + LISTS if lang in ("python", "js", "php", "ruby") else "")) for lang, rule in CALLS.items()}
FLAG = r"--?(?:[a-z][a-z-]{0,30}-)?(?:password|passwd|pass|secret|secret-key|token|api-?key|access-key|requirepass)"
MIXED = rf"(?:\{{|\$\{{?\w|#\{{|%[sv]|'?{QUOTE}\s*(?:\+|\.(?!\w)))"
SPLIT = re.compile(rf"(?<![\w-]){FLAG}{QUOTE}\s*(?:,|=>|\)\s*\.\s*arg\s*\()\s*(?!{QUOTE}|\]|\)|None\b|null\b|nil\b|\w{{1,30}}\s*=[^=])&?[\w$@(]", re.I)
JOINED = re.compile(rf"(?<![\w-]){FLAG}[= ]'?{MIXED}", re.I)
SHORT = re.compile(rf"(?<=[\"'` ])-p'?{MIXED}")
SHORT_SPLIT = re.compile(rf"\bsshpass{QUOTE}\s*,\s*{QUOTE}-p{QUOTE}\s*,(?!\s*{QUOTE})")
CURL = re.compile(rf"\bcurl\b[\s\S]{{0,600}}?(?<![\w-])(?:-u|--user)(?:{QUOTE}\s*,\s*|[ =])(?:[frbu$@]{{0,2}}{QUOTE})?[^,\]\n]{{0,80}}:[^/\s\"'`]{{0,3}}{MIXED}")
OPENSSL = re.compile(rf"\bpass:{MIXED}")
GOOD = {  # 파일은 권한을 600으로 두고, [client] 아래에 password=를 적는다
    "python": 'subprocess.run(["mysqldump", "--defaults-extra-file=/etc/shop/backup.cnf", "shop"], check=True)', "js": 'execFile("mysqldump", ["--defaults-extra-file=/etc/shop/backup.cnf", "shop"], done);', "php": 'proc_open(["mysqldump", "--defaults-extra-file=/etc/shop/backup.cnf", "shop"], $pipes, $opened);',
    "go": 'cmd := exec.Command("mysqldump", "--defaults-extra-file=/etc/shop/backup.cnf", "shop")', "java": 'new ProcessBuilder("mysqldump", "--defaults-extra-file=/etc/shop/backup.cnf", "shop").start();', "kotlin": 'ProcessBuilder("mysqldump", "--defaults-extra-file=/etc/shop/backup.cnf", "shop").start()',
    "cs": 'Process.Start("mysqldump", ["--defaults-extra-file=/etc/shop/backup.cnf", "shop"]);', "ruby": 'system("mysqldump", "--defaults-extra-file=/etc/shop/backup.cnf", "shop")', "rust": 'Command::new("mysqldump").args(["--defaults-extra-file=/etc/shop/backup.cnf", "shop"]).status()?;',
}


def finds(part, before):
    yield from (m.start() for rule in (SPLIT, JOINED, SHORT_SPLIT, CURL, OPENSSL) for m in rule.finditer(part))
    if re.search(r"\b(?:mysql|mysqldump|mysqladmin|mariadb(?:-dump)?|sshpass|7z)\b", before + part):
        yield from (m.start() for m in SHORT.finditer(part))


def add_args(text, out):
    lang = out.lang
    if not re.search(rf"{FLAG}|[\"'` ]-[pu]\b|\bpass:|sshpass|-p[\"'`{{$#%]", text, re.I):
        return
    for m in list(CALLS[lang].finditer(text))[:3000]:
        begin = m.end()
        if m[0].endswith("=") or lang == "rust":
            end = text.find(";", begin, begin + 1500)
            part = text[begin:end if end > 0 else begin + 300]
        elif m[0].lstrip()[0] == "[":
            begin = m.start()
            end = text.find("]", begin, begin + 1500)
            part = text[begin:end if end > 0 else begin + 300]
        else:
            part = arguments(text, begin)[:1500]
        for at in finds(part, text[max(0, begin - 200):begin]):
            line = text.count("\n", 0, begin + at) + 1
            if not out.rows[line - 1].lstrip().startswith(("#", "//", "*", "/*")) and ("cmdi", line) not in out.found:
                out.add("argpass", line, "낮음", False, GOOD[lang])
