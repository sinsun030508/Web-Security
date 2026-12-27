"""모두가 쓰는 임시 폴더에 정해진 이름으로 파일을 만드는 코드를 찾는다. 셸은 code_shell이 본다."""

import re

NAME = r"/(?:var/)?tmp/(?!\w{1,40}/)[\w.-]{1,100}"  # 폴더를 따로 만들어 쓰면 그 폴더의 권한이 정한다
TEXT = r"[\"'`]" + NAME + r"[\"'`]"
C_NAME = r"\"" + NAME + r"\""
CHECKS = {
    "python": r"(?<![\w.])(?:io\.|codecs\.)?open\(\s{0,3}" + TEXT + r"\s{0,3},\s{0,3}(?:mode\s{0,3}=\s{0,3})?[\"'][wa]|\bPath\(\s{0,3}" + TEXT + r"\s{0,3}\)\.(?:write_text|write_bytes|open\(\s{0,3}[\"'][wa])|\btempfile\.mktemp\((?![^)\n]{0,80}\bdir\s{0,3}=)(?![^\n]{0,80}\bpipe\b)",
    "js": r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)\(\s{0,3}" + TEXT,
    "php": r"\bfile_put_contents\(\s{0,3}" + TEXT + r"|(?<![\w>:])fopen\(\s{0,3}" + TEXT + r"\s{0,3},\s{0,3}[\"'][wac]|\bfile_put_contents\(\s{0,3}sys_get_temp_dir\(\)\s{0,3}\.\s{0,3}[\"']/?[\w.-]{1,100}[\"']\s{0,3},",
    "java": r"\bnew\s{1,3}(?:FileWriter|FileOutputStream|PrintWriter)\(\s{0,3}(?:new\s{1,3}File\(\s{0,3})?" + C_NAME + r"|\bFiles\.(?:write|writeString|newBufferedWriter|newOutputStream)\(\s{0,3}(?:Path\.of|Paths\.get)\(\s{0,3}" + C_NAME,
    "kotlin": r"\bFile\(\s{0,3}" + C_NAME + r"\s{0,3}\)\.(?:writeText|writeBytes|outputStream|bufferedWriter|printWriter)\b",
    "go": r"\bos\.Create\(\s{0,3}" + TEXT + r"|\b(?:os|ioutil)\.WriteFile\(\s{0,3}" + TEXT,
    "ruby": r"\b(?:File|IO)\.(?:write|binwrite)\(\s{0,3}" + TEXT + r"|\bFile\.(?:open|new)\(\s{0,3}" + TEXT + r"\s{0,3},\s{0,3}[\"'][wa]",
    "c": r"(?<![\w.>])fopen\(\s{0,3}" + C_NAME + r"\s{0,3},\s{0,3}\"[wa][^\"x]{0,4}\"|(?<![\w.>:])(?:mktemp|tmpnam|tempnam|_mktemp)\(\s{0,3}[\w\"NLU]",
    "rust": r"\bFile::create\(\s{0,3}" + C_NAME + r"|\bfs::write\(\s{0,3}" + C_NAME,
}
CHECKS = {lang: re.compile(p) for lang, p in CHECKS.items()}
LANGS = set(CHECKS)
NOTE = re.compile(r"\s{0,60}(?:#(?!include)|//|\*|/\*|>>>)")


def add_tmpnames(text, out):
    pattern = CHECKS[out.lang]
    if not pattern.search(text):
        return
    for no, row in enumerate(text.split("\n"), 1):
        if not NOTE.match(row) and (m := pattern.search(row[:3000])) and not re.search(r"(?:^|\s)(?://|#)", row[:m.start()]):
            out.add("tmpname", no, "낮음")
