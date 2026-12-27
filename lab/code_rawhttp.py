"""요청의 길이를 헷갈리게 읽는 곳: 소켓에서 직접 읽는 코드(rawhttp)와 느슨한 읽기를 켠 설정(loosehttp).

직접 읽는 코드는 `Content-Length`만 보고 끊는 일이 많다. 앞뒤의 서버가 `Transfer-Encoding`을 먼저 보면 끝나는 자리가 달라진다.
"""

import re

from lab.code_shared import NOTE

LANGS = {"python", "js", "java", "kotlin", "go", "c", "cs", "ruby", "rust", "php", "shell"}
TAKES = re.compile(r"\bnet\.createServer\(|\bnew ServerSocket\(|\bServerSocket\(|\bServerSocketChannel\b|\bnet\.Listen(?:TCP)?\(|\bTcpListener\b|\bTCPServer\b|\bStreamRequestHandler\b|\basyncio\.start_server\(|\.accept\(\)|\baccept4?\(|\bstream_socket_(?:server|accept)\(|\bsocket_accept\(")
FINDS = re.compile(r"(?:(?:starts_?with|start_with\?|strip_prefix|hasprefix|str(?:n?case)?(?:n?cmp|str)|strncasecmp|strnicmp|sscanf|indexof|index|find|search|match|matches|exec|compile|mustcompile|scan|preg_match|stri?pos|equalsignorecase|equalfold|contains|regex|split)\(\s{0,3}[^\n]{0,40}|/\^?|==\s?b?|=~\s?/|case )[rb]{0,2}[\"'`]?[\^(?:i)\\rn]{0,12}content-length|[\"'`]content-length:?[\"'`]\s?(?:==|=>)", re.I)
OTHER = re.compile(r"transfer-encoding|transferencoding|jsonrpc|json-rpc|language-?server", re.I)
LOOSE = re.compile(r"\binsecureHTTPParser\s?:\s?true\b|--insecure-http-parser\b|\bsetRejectIllegalHeader\(\s?false\s?\)|\brejectIllegalHeader\s?=\s?\"false\"|(?:^|\s|--)(?:permit[-_]obsolete[-_]folding|strip[-_]header[-_]spaces)(?:\s?=\s?True\b|(?=\s|\Z))")


def add_raw(text, out):
    rows = ["" if len(row) > 1000 or NOTE.match(row) else row for row in text.split("\n")]
    for no, row in enumerate(rows, 1):
        if LOOSE.search(row):
            out.add("loosehttp", no, "중간")
    if out.lang == "shell" or OTHER.search(text) or not TAKES.search(text):
        return
    for no, row in enumerate(rows, 1):
        if FINDS.search(row):
            out.add("rawhttp", no, "중간", unsure=True)
            return
