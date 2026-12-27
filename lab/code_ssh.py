"""다른 컴퓨터에서 실행할 명령에 받은 값을 섞는 코드를 찾는다. `ssh`는 인자를 따로 넘겨도 서버로 갈 때 한 줄로 이어 붙이고, 그 줄은 서버의 셸이 읽는다."""

import re

OPTION = re.compile(r"""\s*[rbu$@]?["'`]-(\w)([^"'`]*)["'`]\s*""")
TAKES = "BbcDEeFIiJLlmOoPpQRSWw"  # 뒤에 값이 오는 ssh의 옵션
PROGRAM = re.compile(r"""\s*@?["'`](?:[^"'`\n]{0,60}[/\\])?ssh(?:\.exe)?["'`]\s*""", re.I)
# 언어: (부르는 모양, 파일에 있어야 하는 말, 명령이 몇 번째 값인지)
CALLS = {
    "js": [(r"\.execCommand\s*\(", r"\bnode-ssh\b", 0), (r"\b\w{0,30}(?i:conn|connection|ssh|client)\.exec\s*\(", r"[\"']ssh2(?:-promise)?[\"']", 0)],
    "php": [(r"\bssh2_exec\s*\(", "", 1), (r"\$(?:this\s*->\s*)?\w{0,30}(?i:ssh)\w{0,30}\s*->\s*exec\s*\(", "", 0)],
    "java": [(r"\.setCommand\s*\(", r"\bjsch\b|\bChannelExec\b", 0), (r"\.createExecChannel\s*\(|\.executeRemoteCommand\s*\(", "", 0)],
    "go": [(r"\.(?:Run|Output|CombinedOutput|Start)\s*\(", r"golang\.org/x/crypto/ssh\"", 0)],
    "cs": [(r"\.(?:RunCommand|CreateCommand)\s*\(", r"\bRenci\.SshNet\b|\bSshClient\b", 0)],
    "ruby": [(r"\.exec!?(?=[ \t(])", r"\bNet::SSH\b", 0)],
}
CALLS = {lang: [(re.compile(call), re.compile(need), at) for call, need, at in rows] for lang, rows in CALLS.items()}
SPAWN = re.compile(r"""\b(?:execFile|spawn)(?:Sync)?\s*\(\s*["'`](?:[^"'`\n]{0,60}/)?ssh["'`]\s*,\s*\[""")


def remote_words(args):
    """`ssh`에 넘긴 값(소스에 적힌 그대로)에서, 옵션과 서버의 이름을 뺀 나머지. 서버의 셸이 읽는 것은 이것뿐이다."""
    at = 0
    while at < len(args) and (m := OPTION.fullmatch(args[at])):
        at += 2 if m[1] in TAKES and not m[2] else 1
    return args[at + 1:]


def is_ssh(first):
    return bool(PROGRAM.fullmatch(first))


def remote_calls(lang, text):
    """라이브러리로 다른 컴퓨터의 명령을 실행하는 곳의 (모양, 명령이 몇 번째인지)."""
    return [(call, at) for call, need, at in CALLS.get(lang, ()) if need.search(text)]
