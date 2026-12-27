"""내려받은 파일을 확인하지 않고 바로 실행하거나 설치하는 곳(fetchrun)을 찾는다. 셸과 PowerShell은 pipeshell과 plainget이 본다.

같은 함수 안에서 받고, 그 이름의 파일에 쓰고, 같은 이름을 실행할 때만 알린다. 지문이나 서명을 말하는 함수는 넘어간다.
"""

import re

from lab.code_shared import NOTE
from lab.code_unzip import around

GET = {
    "python": r"\burlretrieve\(|\burlopen\(|\brequests\.get\(|\bhttpx\.(?:get|stream)\(|\bsession\.get\(|\bwget\.download\(",
    "js": r"\bfetch\(|\baxios(?:\.get)?\(|\bhttps?\.get\(|\bgot(?:\.stream)?\(|\bdownload\(",
    "php": r"\bfile_get_contents\([ \t]*(?:\$\w{1,60}|[\"']https?:)|\bcurl_exec\(|\bHttp::get\(|->get\([ \t]*[\"']https?:|\bcopy\([ \t]*(?:\$url|[\"']https?:)",
    "ruby": r"\bURI\.open\(|\bNet::HTTP\.|\bHTTParty\.get|\bFaraday\.get|\bopen\([ \t]*[\"']https?:|\bURI\([^\n)]{1,200}\)\.(?:open|read)",
    "go": r"\bhttp\.Get\(|\b\w{1,40}\.Do\([ \t]*\w{0,40}[rR]eq", "java": r"\.openStream\(\)|\bHttpClient\b|\.openConnection\(\)|\bcopyURLToFile\(|\.getInputStream\(\)|BodyHandlers\.ofFile\(",
    "kotlin": r"\.openStream\(\)|\.openConnection\(\)|\bHttpClient\b|\.readBytes\(\)|BodyHandlers\.ofFile\(", "cs": r"\.Get(?:Stream|ByteArray)Async\(|\.GetAsync\(|\.DownloadFile(?:TaskAsync|Async)?\(|\.DownloadData\(",
    "rust": r"\breqwest::(?:blocking::)?get\(|\bureq::get\(|\.get\([^\n]{1,200}\)\.send\(\)",
}
NAME = r"(?P<n>\$?[A-Za-z_]\w{0,60})"
SAVE = {
    "python": rf"\burlretrieve\([^,\n]{{1,200}},[ \t]*{NAME}|\bopen\([ \t]*(?P<n2>\w{{1,60}})[ \t]*,[ \t]*[\"'][wx]b|\b(?P<n3>\w{{1,60}})\.write_bytes\(",
    "js": rf"\bcreateWriteStream\([ \t]*{NAME}|\bwriteFile(?:Sync)?\([ \t]*(?P<n2>\w{{1,60}})[ \t]*,|\bdownload\([^,\n]{{1,200}},[ \t]*(?P<n3>\w{{1,60}})",
    "php": rf"\bfile_put_contents\([ \t]*{NAME}|\bfopen\([ \t]*(?P<n2>\$\w{{1,60}})[ \t]*,[ \t]*[\"']w|\bcopy\([^,\n]{{1,200}},[ \t]*(?P<n3>\$\w{{1,60}})",
    "ruby": rf"\bFile\.(?:open|write|binwrite)\([ \t]*{NAME}|\bIO\.copy_stream\([^,\n]{{1,200}},[ \t]*(?P<n2>\w{{1,60}})", "go": rf"\bos\.(?:Create|OpenFile|WriteFile)\([ \t]*{NAME}",
    "java": rf"\bFiles\.(?:copy|write)\((?:[^,\n]{{1,200}},)?[ \t]*{NAME}|new FileOutputStream\([ \t]*(?P<n2>\w{{1,60}})|\bcopyURLToFile\([^,\n]{{1,200}},[ \t]*(?P<n3>\w{{1,60}})|\bofFile\([ \t]*(?P<n4>\w{{1,60}})",
    "kotlin": rf"\b{NAME}\.(?:writeBytes|outputStream)\(|\bFiles\.copy\([^,\n]{{1,200}},[ \t]*(?P<n2>\w{{1,60}})|\bofFile\([ \t]*(?P<n3>\w{{1,60}})",
    "cs": rf"\bFile\.(?:WriteAllBytes(?:Async)?|Create|OpenWrite)\([ \t]*{NAME}|new FileStream\([ \t]*(?P<n2>\w{{1,60}})|\.DownloadFile\w{{0,10}}\([^,\n]{{1,200}},[ \t]*(?P<n3>\w{{1,60}})", "rust": rf"\bFile::create\([ \t]*&?{NAME}|\bfs::write\([ \t]*&?(?P<n2>\w{{1,60}})",
}
RUN = {
    "python": r"\bsubprocess\.(?:run|call|check_call|check_output|Popen)\(|\bos\.(?:system|startfile|exec\w{1,3}|spawn\w{1,3})\(|\brunpy\.run_path\(|\bctypes\.CDLL\(|\bexec\([^\n]{0,80}open\(",
    "js": r"\b(?:exec|execFile|spawn)(?:Sync)?\(|\bshell\.openPath\(|\brequire\([ \t]*\w|\bimport\([ \t]*\w", "php": r"\b(?:exec|shell_exec|system|passthru|proc_open|popen)\(|\b(?:include|require)(?:_once)?\b|`[^`\n]{0,200}\$",
    "ruby": r"\bsystem\(|\bexec\(|\bspawn\(|\bOpen3\.\w{1,20}\(|\bload\(?|`[^`\n]{0,200}#\{", "go": r"\bexec\.Command(?:Context)?\(|\bsyscall\.Exec\(|\bplugin\.Open\(", "java": r"new ProcessBuilder\(|\.exec\(|new URLClassLoader\(|\bSystem\.load\(",
    "kotlin": r"\bProcessBuilder\(|\.exec\(|\bURLClassLoader\(|\bSystem\.load\(", "cs": r"\bProcess\.Start\(|new ProcessStartInfo\(|\bFileName[ \t]*=|\bAssembly\.Load(?:File|From)\(", "rust": r"\bCommand::new\(|\bLibrary::new\(",
}
SURE = re.compile(r"(?i)sha-?(?:1|256|384|512)|md5|checksum|digest|hash|signature|verif|gpg|minisign|cosign|ed25519|integrity|authenticode|signtool|codesign")
# 실행하는 말과 파일 이름 사이에 올 수 있는 것. 파일을 다른 프로그램에 자료로 넘기는 줄은 알리지 않는다
BETWEEN = r"""(?:[\s(\[{&"'`$,.+@]|#\{|\b(?:str|String|string|escapeshellarg|Shellwords\.escape|sys\.executable|List\.of|context\.\w+\(\)|\w{0,20}[cC]tx|sudo|sh|bash|cmd|python3?|node|php|ruby|java|msiexec|installer|process\.execPath)\b(?:\.exe\b)?|[-/](?:c|C|i|jar|pkg)\b){0,20}"""
LANGS = set(GET)
GET, SAVE, RUN = ({lang: re.compile(p) for lang, p in table.items()} for table in (GET, SAVE, RUN))


def add_runs(text, out, lang):
    if not GET[lang].search(text) or not RUN[lang].search(text) or not SAVE[lang].search(text):
        return
    rows = text.split("\n")
    for no, row in enumerate(rows):
        if len(row) > 1000 or NOTE.match(row) or not (run := RUN[lang].search(row)):
            continue
        body = around(rows, no + 1)
        if SURE.search(body) or not GET[lang].search(body):
            continue
        names = {n for m in SAVE[lang].finditer(body) for n in m.groupdict().values() if n}
        if any(re.match(BETWEEN + r"(?<![\w])" + re.escape(n.lstrip("$")) + r"(?!\w)", row[run.end():][:400]) for n in names):
            out.add("fetchrun", no + 1, "중간", unsure=True)
