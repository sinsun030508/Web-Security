"""서버 프로그램 설정 검사: sshd_config, php.ini, redis.conf, pg_hba.conf, postgresql.conf, my.cnf, mongod.conf, squid.conf에서 위험한 줄을 찾는다.

프로그램마다 같은 설정을 두 번 적었을 때 쓰는 줄이 다르다(sshd와 pg_hba와 squid는 먼저 적은 것, 나머지는 나중 것). 그 순서대로 읽는다.
"""

import ipaddress
import re

SSH = re.compile(r"^[ \t]*(?:PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|AuthorizedKeysFile|KbdInteractiveAuthentication|ChallengeResponseAuthentication|X11Forwarding|AllowUsers|AllowGroups|Subsystem|UsePAM|MaxAuthTries|StrictModes|GatewayPorts|Match[ \t]+(?:User|Group|Address|all))[ \t]+\S", re.M | re.I)
PHP = re.compile(r"^[ \t]*(?:display_errors|display_startup_errors|allow_url_(?:fopen|include)|expose_php|error_reporting|disable_functions|open_basedir|upload_max_filesize|post_max_size|memory_limit|session\.\w{3,30}|cgi\.fix_pathinfo|xdebug\.\w{3,30}|log_errors)[ \t]*=", re.M)
REDIS = re.compile(r"^(?:protected-mode|requirepass|masterauth|appendonly|appendfsync|rdbcompression|dbfilename|maxmemory|maxmemory-policy|aclfile|replicaof|sentinel|tcp-keepalive|enable-debug-command|user[ \t]+\S+[ \t]+(?:on|off)\b)[ \t]*\S", re.M)
HBA = re.compile(r"^[ \t]*(local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)[ \t]+(\"[^\"\n]*\"|[^\s#]+)[ \t]+(\"[^\"\n]*\"|[^\s#]+)[ \t]+([^\n#]{2,300})", re.M)
HBA_WAYS = {"trust", "reject", "md5", "password", "scram-sha-256", "gss", "sspi", "ident", "peer", "ldap", "radius", "cert", "pam", "bsd", "oauth"}
PG = re.compile(r"^[ \t]*(?:listen_addresses|shared_buffers|max_connections|wal_level|password_encryption|ssl_cert_file|hba_file|log_timezone|default_text_search_config|dynamic_shared_memory_type|unix_socket_directories)[ \t]*=?[ \t]*['\w]", re.M)
MY = re.compile(r"^\[(?:mysqld|mysqld_safe|mariadb|mariadbd|server|client|client-server|mysql|mysqldump)(?:-[\d.]+)?\][ \t]*$", re.M)
MONGO = re.compile(r"^(?:net|storage|systemLog|processManagement|security):[ \t]*(?:#[^\n]*)?\n(?:[ \t]*(?:#[^\n]*)?\n)*[ \t]+\w+:", re.M)
ON = {"on", "1", "yes", "true"}
SHORT = 20
OLD_WAYS = re.compile(r"(?<![\w-])(?:3des-cbc|aes\d{3}-cbc|blowfish-cbc|cast128-cbc|arcfour\w{0,4}|hmac-md5[\w@.-]{0,30}|hmac-sha1-96[\w@.-]{0,30}|diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss)(?![\w-])")


def kind_of(text):
    """어느 프로그램의 설정인가. 모르면 빈 글."""
    if len(set(m[0].split()[0].lower() for m in SSH.finditer(text))) >= 2 or re.search(r"^[ \t]*(?:PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)[ \t]+(?:yes|no|prohibit-password|without-password|forced-commands-only)[ \t]*$", text, re.M | re.I):
        return "sshd"
    if hba_rows(text):
        return "hba"
    if MY.search(text):
        return "my"
    if re.search(r"^\[PHP\]", text, re.M) or len(set(m[0].strip(" \t=") for m in PHP.finditer(text))) >= 2:
        return "php"
    if len(set(m[0].split()[0] for m in REDIS.finditer(text))) >= 2 or re.search(r"^(?:protected-mode[ \t]+(?:yes|no)|requirepass[ \t]+\S+)[ \t]*$", text, re.M):
        return "redis"
    if len(set(re.split(r"[ \t=]", m[0].strip())[0] for m in PG.finditer(text))) >= 2 or re.search(r"^[ \t]*listen_addresses[ \t]*=", text, re.M):
        return "pg"
    if SQUID.search(text):
        return "squid"
    if MONGO.search(text) and re.search(r"^[ \t]+(?:bindIp|bindIpAll|dbPath|authorization):", text, re.M):
        return "mongo"
    return ""


def check(text, out):
    kind = kind_of(text)
    if kind:
        {"sshd": check_ssh, "hba": check_hba, "my": check_my, "php": check_php, "redis": check_redis, "pg": check_pg, "mongo": check_mongo, "squid": check_squid}[kind](text, out)
    return kind


def loopback(address):
    return address.strip("-[]'\"") in ("127.0.0.1", "::1", "localhost", "") or address.startswith(("127.", "/"))


# ---- SSH ----

SSH_GOOD = "PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes"


def check_ssh(text, out):
    used, where, inside = {}, 0, ""  # 바깥 설정은 먼저 적은 것만 쓰인다
    rows = []
    for no, row in enumerate(text.split("\n"), 1):
        said = re.match(r"[ \t]*([A-Za-z]\w{1,40})(?:[ \t]*=[ \t]*|[ \t]+)([^\n]{1,2000})", row)
        if not said:
            continue
        name, value = said[1].lower(), re.split(r"[ \t]#", said[2])[0].strip().strip('"')
        if name == "match":
            where, inside = no, value
            continue
        first = used.setdefault((where, name), (no, value.lower()))
        rows.append((no, name, value.lower(), inside, first))
    outside = {name: value for (at, name), (_no, value) in used.items() if not at}
    by_word = outside.get("passwordauthentication", "yes") != "no" or outside.get("kbdinteractiveauthentication", outside.get("challengeresponseauthentication", "")) == "yes" and outside.get("usepam") == "yes" and "passwordauthentication" not in outside
    for no, name, value, inside, first in rows:
        if first[0] != no:
            if first[1] != value and name in ("passwordauthentication", "permitrootlogin", "permitemptypasswords", "kbdinteractiveauthentication", "pubkeyauthentication", "strictmodes", "x11forwarding"):
                out.add("높음" if value == "no" and first[1] == "yes" else "중간", "뒤에 적은 설정은 쓰이지 않음", no, f"sshd는 같은 설정이 여러 번 나오면 먼저 나온 {first[0]}행의 `{first[1]}`만 씁니다. 이 줄을 고쳐도 아무것도 달라지지 않습니다.",
                        "한 줄만 남기고, `sudo sshd -T`로 진짜 쓰이는 값을 확인합니다. 우분투에서는 `/etc/ssh/sshd_config.d/`의 파일이 이 파일보다 먼저 읽힙니다.", "sudo sshd -T | grep -i passwordauthentication", "brute")
            continue
        narrow = re.match(r"address\b", inside, re.I) and "0.0.0.0/0" not in inside and "*" not in inside
        if name == "permitemptypasswords" and value == "yes":
            out.add("높음", "빈 비밀번호로 들어올 수 있음", no, "비밀번호를 정하지 않은 계정이 하나라도 있으면 이름만 알고 들어옵니다.", "끕니다.", "PermitEmptyPasswords no", "brute")
        elif name == "permitrootlogin" and value == "yes" and not narrow:
            out.add("높음" if by_word else "중간", "root로 바로 들어올 수 있음", no, "공격자는 `root`라는 이름을 이미 압니다. " + ("비밀번호로도 들어올 수 있어, 맞히기만 하면 서버 전체를 빼앗깁니다." if by_word else "키로만 들어오지만, 누가 들어와 무엇을 했는지 기록에서 나눌 수 없습니다."),
                    "사람마다 계정을 만들고, 필요할 때만 `sudo`를 씁니다. 끄기 전에 그 계정의 키로 들어와지는지 다른 창에서 확인합니다.", SSH_GOOD, "brute")
        elif name == "passwordauthentication" and value == "yes" and not narrow:
            out.add("중간", "비밀번호로 들어올 수 있음", no, "인터넷에 열린 SSH에는 하루에도 수천 번씩 비밀번호를 맞혀 보는 요청이 옵니다. 약한 계정 하나면 뚫립니다.", "키로만 들어오게 합니다. 끄기 전에 키로 들어와지는지 다른 창에서 확인하고, 창 하나는 열어 둡니다.", SSH_GOOD, "brute")
        elif name == "strictmodes" and value == "no":
            out.add("중간", "남이 고칠 수 있는 키 파일도 믿음", no, "같은 서버의 다른 사용자가 `authorized_keys`를 고칠 수 있는 상태여도 그대로 씁니다.", "켜 두고, 파일의 권한을 고칩니다.", "StrictModes yes", "access")
        elif name == "hostbasedauthentication" and value == "yes" or name == "ignorerhosts" and value == "no":
            out.add("중간", "보낸 컴퓨터를 보고 들여보냄", no, "사람이 아니라 컴퓨터를 믿습니다. 그 가운데 하나가 뚫리면 이 서버도 열립니다.", "키로 사람을 확인합니다.", "HostbasedAuthentication no\nIgnoreRhosts yes", "access")
        elif name == "gatewayports" and value == "yes":
            out.add("중간", "SSH로 연 통로를 아무나 씀", no, "`ssh -R`로 연 포트가 이 서버의 모든 주소에서 열립니다. 직원 한 사람이 회사 안의 서비스를 인터넷에 내놓을 수 있습니다.", "끄고, 꼭 필요한 계정에만 `Match User`로 켭니다.", "GatewayPorts no", "access")
        elif name == "permituserenvironment" and value == "yes":
            out.add("중간", "사용자가 환경 변수를 정함", no, "명령 하나만 쓰게 묶어 둔 계정이 `LD_PRELOAD` 같은 값으로 그 제한을 벗어날 수 있습니다.", "끕니다.", "PermitUserEnvironment no", "access")
        elif name == "loglevel" and value in ("quiet", "fatal"):
            out.add("중간", "로그인 기록을 남기지 않음", no, "누가 들어왔는지, 몇 번 틀렸는지 알 수 없습니다. `fail2ban`도 볼 기록이 없습니다.", "기본값으로 둡니다. 어느 키로 들어왔는지도 보려면 `VERBOSE`로 합니다.", "LogLevel VERBOSE", "")
        elif name == "maxauthtries" and value.isdecimal() and int(value) > 10:
            out.add("낮음", "한 번 이어서 여러 번 틀릴 수 있음", no, f"접속 하나에서 {int(value)}번까지 시도합니다. 기본값은 6번입니다.", "줄입니다.", "MaxAuthTries 4", "brute")
        elif name == "protocol" and "1" in re.split(r"\D", value):
            out.add("높음", "깨진 SSH 1판을 씀", no, "통신을 엿듣고 바꿀 수 있는 옛 규격입니다. 지금 나오는 프로그램에는 이 설정이 없습니다.", "이 줄을 지우고 서버를 새 판으로 올립니다.", "# Protocol 줄을 지움", "")
        elif name in ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms") and not value.startswith("-") and (old := OLD_WAYS.findall(value)):
            out.add("낮음", "오래된 암호 방식을 켬", no, f"{', '.join(f'`{o}`' for o in old[:3])}은(는) 새 판의 sshd가 기본으로 끈 방식입니다.", "이 줄을 지우면 안전한 기본값을 씁니다.", f"# {name} 줄을 지움", "")


# ---- PHP ----

def settings(text, split=r"[ \t]*=[ \t]*", notes=";#"):
    """{이름: (줄, 값)}. 나중에 적은 것이 이긴다."""
    found = {}
    for no, row in enumerate(text.split("\n"), 1):
        row = row.strip()[:3000]
        if not row or row[0] in notes:
            continue
        name, *rest = re.split(split, row, maxsplit=1)
        value = rest[0].strip() if rest else ""
        value = value[1:].split(value[0])[0] if value[:1] in ("'", '"') else re.split(rf"[ \t]*[{notes}]", value)[0].strip()
        found[name.strip()] = (no, value)
    return found


PHP_RULES = [  # (이름, 켜졌을 때 문제인지, 심각도, 제목, 까닭, 막는 법, 고친 설정, 심화 편)
    ("allow_url_include", True, "높음", "다른 서버의 파일을 코드로 실행함", "`include`에 주소가 들어가면 그 주소의 글을 PHP로 실행합니다. 경로 조작 하나가 서버를 빼앗기는 일이 됩니다.", "끕니다. PHP 7.4부터는 쓰지 말라고 한 설정입니다.", "allow_url_include = Off", "traversal"),
    ("display_errors", True, "중간", "오류 내용을 화면에 보여 줌", "파일 경로와 SQL 문장이 드러나 다음 공격의 단서가 됩니다. 개발하는 컴퓨터라면 괜찮습니다.", "기록에만 남깁니다.", "display_errors = Off\nlog_errors = On", "errors"),
    ("display_startup_errors", True, "낮음", "켜질 때의 오류를 화면에 보여 줌", "설치된 확장 기능과 폴더가 드러납니다.", "기록에만 남깁니다.", "display_startup_errors = Off", "errors"),
    ("log_errors", False, "낮음", "오류를 기록하지 않음", "공격이 만든 오류가 어디에도 남지 않습니다.", "기록에 남깁니다.", "log_errors = On", ""),
    ("expose_php", True, "낮음", "PHP의 판을 알려 줌", "응답의 `X-Powered-By`에 판이 적혀, 그 판의 알려진 취약점을 바로 시도할 수 있습니다.", "숨기고, 업데이트를 꾸준히 합니다.", "expose_php = Off", "errors"),
    ("session.use_only_cookies", False, "높음", "주소에 적은 세션 번호도 받음", "공격자가 자기가 아는 번호를 링크에 넣어 보내고, 로그인한 뒤에 같은 번호로 들어옵니다.", "쿠키로만 받습니다.", "session.use_only_cookies = 1", "fixation"),
    ("session.use_trans_sid", True, "중간", "세션 번호를 주소에 붙임", "주소는 방문 기록, Referer, 붙여 넣은 링크에 남아 남에게 전해집니다.", "끕니다.", "session.use_trans_sid = 0", "fixation"),
    ("session.use_strict_mode", False, "낮음", "만든 적 없는 세션 번호를 받아 줌", "공격자가 정한 번호로 세션이 만들어집니다. 로그인할 때 `session_regenerate_id(true)`를 부르지 않으면 그 번호로 들어옵니다.", "켜고, 로그인할 때 번호를 새로 만듭니다.", "session.use_strict_mode = 1", "fixation"),
    ("session.cookie_httponly", False, "낮음", "스크립트가 로그인 쿠키를 읽을 수 있음", "XSS가 하나 있으면 쿠키를 훔쳐 갑니다. 코드에서 `session_set_cookie_params`로 정하고 있다면 괜찮습니다.", "켭니다. HTTPS로 여는 사이트라면 `cookie_secure`도 켭니다.", "session.cookie_httponly = 1\nsession.cookie_secure = 1\nsession.cookie_samesite = Lax", "xss"),
    ("enable_dl", True, "낮음", "코드가 확장 기능을 불러올 수 있음", "올린 파일을 확장 기능으로 불러오면 `disable_functions`로 막은 것이 풀립니다.", "끕니다.", "enable_dl = Off", "upload"),
    ("xdebug.remote_connect_back", True, "높음", "요청한 사람에게 디버거를 연결함", "디버거에 연결된 사람은 서버에서 아무 코드나 실행합니다.", "서비스하는 서버에서는 Xdebug를 지웁니다.", "; xdebug는 개발하는 컴퓨터에만 설치함", "errors"),
    ("xdebug.discover_client_host", True, "높음", "요청한 사람에게 디버거를 연결함", "디버거에 연결된 사람은 서버에서 아무 코드나 실행합니다.", "서비스하는 서버에서는 Xdebug를 지웁니다.", "; xdebug는 개발하는 컴퓨터에만 설치함", "errors"),
]


def check_php(text, out):
    found = settings(text, notes=";")
    for name, bad_on, *said in PHP_RULES:
        if name in found:
            line, value = found[name]
            if (value.lower() in ON or name == "display_errors" and value.lower() == "stdout") == bad_on:
                severity, title, why, fix, good, deep = said
                out.add(severity, title, line, why, fix, good, deep)


# ---- Redis ----

def check_redis(text, out):
    lines, users = {}, []
    for no, row in enumerate(text.split("\n"), 1):
        words = row.split()
        if words and words[0][0] != "#":
            name = words[0].lower()
            lines[name] = (no, [w.strip("\"'") for w in words[1:]])
            if name in ("requirepass", "masterauth", "sentinel") and len(words) > 1:
                out.problems.secrets.update(w.strip("\"'") for w in words[1:] if name != "sentinel" or words[1] == "auth-pass" and w not in words[1:3])
            if name == "user":
                users.append((no, words[1:]))
                out.problems.secrets.update(w[1:] for w in words[2:] if w[0] in ">#" and len(w) > 4)
    bind = lines.get("bind", (0, []))[1]
    exposed = not bind or not all(loopback(a.lstrip("-")) for a in bind)
    guard, (pass_line, words) = lines.get("protected-mode", (0, ["yes"])), lines.get("requirepass", (0, [""]))
    word = "".join(words[:1])
    open_user = next((no for no, u in users if u[:1] == ["default"] and "on" in u and "nopass" in u), 0)
    locked = word or any(u[:1] == ["default"] and ("off" in u or any(w[0] in ">#" for w in u)) for _no, u in users) or "aclfile" in lines
    good = "bind 127.0.0.1 -::1\nprotected-mode yes\nrequirepass <openssl rand -hex 32로 만든 값>"
    line = lines["bind"][0] if bind and exposed else guard[0]
    if exposed and (open_user or guard[1][:1] == ["no"] and not locked):
        watcher = "sentinel" in lines
        out.add("중간" if watcher else "높음", "비밀번호 없이 누구나 접속함", open_user or line or 1, "모든 주소에서 기다리고, 비밀번호가 없고, 이럴 때 막아 주는 보호 기능도 꺼져 있습니다. " + ("접속한 사람은 주 서버를 바꾸라고 시킬 수 있습니다." if watcher else "접속한 사람은 로그인 정보를 읽고 지우며, 저장할 파일의 이름을 바꿔 예약 작업이나 SSH 키를 써넣어 서버를 빼앗기도 합니다."),
                "앱과 같은 서버라면 127.0.0.1에서만 기다립니다. 다른 서버라면 안쪽 주소만 적고 비밀번호와 방화벽을 함께 씁니다.", good, "access")
    elif bind and exposed and any(a.lstrip("-") in ("0.0.0.0", "*", "::") for a in bind) and locked:
        out.add("낮음", "모든 주소에서 기다림", line, "비밀번호가 있지만 통신은 암호화되지 않고, 틀려도 막지 않아 1초에 수만 번씩 맞혀 볼 수 있습니다.", "앱 서버와 이어진 안쪽 주소만 적습니다.", "bind 127.0.0.1 10.0.0.5", "access")
    if word and len(word) < SHORT:
        out.add("중간" if exposed else "낮음", "Redis의 비밀번호가 짧음", pass_line, f"{len(word)}글자입니다. Redis는 아주 빨라서 짧은 비밀번호는 금세 맞힙니다. 설정 파일의 설명에도 그렇게 적혀 있습니다.", "사람이 외울 필요가 없으니 긴 난수를 씁니다.", "requirepass <openssl rand -hex 32로 만든 값>", "brute")
    for name in ("enable-debug-command", "enable-module-command", "enable-protected-configs"):
        if name in lines and lines[name][1][:1] == ["yes"]:
            out.add("중간", "위험한 명령을 누구에게나 엶", lines[name][0], "접속한 사람이 모듈을 불러오거나 저장할 곳을 바꿔, 데이터베이스를 넘어 서버에서 명령을 실행할 수 있습니다.", "끄거나, 같은 컴퓨터에서만 쓰게 합니다.", f"{name} no", "")


# ---- PostgreSQL ----

def hba_rows(text):
    """[(줄, 종류, 데이터베이스, 사용자, 주소 또는 None, 방법)]"""
    out = []
    for m in HBA.finditer(text):
        kind, base, who, rest = m[1], m[2].strip('"'), m[3].strip('"'), m[4].split()
        address = None
        if kind != "local":
            address = rest.pop(0) if rest else ""
            if rest and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*::[0-9a-fA-F:]*", rest[0]):
                address += "/" + rest.pop(0)
        if rest and rest[0].lower() in HBA_WAYS:
            out.append((text.count("\n", 0, m.start(1)) + 1, kind, base, who, address, rest[0].lower()))
    return out


def network(address):
    if address == "all":
        return "all"
    try:
        return ipaddress.ip_network(address, strict=False)
    except ValueError:
        return None


def covers(first, later):
    """앞줄에 맞는 접속이 뒷줄에 맞는 접속을 모두 품는가."""
    (_n, kind, base, who, address, _w), (_n2, kind2, base2, who2, address2, _w2) = first, later
    if kind != kind2 and not (kind == "host" and kind2 != "local"):
        return False
    if base not in ("all", base2) or who not in ("all", who2) or base == "all" and "replication" in base2.split(","):
        return False
    if address is None or address == address2 or address == "all":
        return True
    big, small = network(address), network(address2)
    if small == "all" or big is None or small is None:
        return False
    return big.version == small.version and small.subnet_of(big)


def check_hba(text, out):
    rows = hba_rows(text)[:500]
    for n, row in enumerate(rows):
        line, kind, base, who, address, way = row
        net = network(address) if address else None
        anywhere = net == "all" or net not in (None, "all") and net.prefixlen == 0
        here = kind == "local" or address in ("localhost", "samehost") or net not in (None, "all") and net.is_loopback
        good = f"hostssl  {base if base != 'all' else 'shop'}  {who if who not in ('all', 'postgres') else 'shop'}  10.0.0.20/32  scram-sha-256"
        if way == "reject":
            if first := next((r for r in rows[:n] if r[5] != "reject" and covers(r, row)), None):
                out.add("높음", "뒤에 적은 거절은 닿지 않음", line, f"위에서부터 읽다가 처음 맞는 줄만 씁니다. {first[0]}행이 먼저 맞아 이 줄은 쓰이지 않습니다.", "거절하는 줄을 위로 옮깁니다.", "# reject 줄을 먼저 적고, 그 아래에 허용할 것을 적음", "access")
        elif way == "trust" and not here:
            out.add("높음", "비밀번호 없이 데이터베이스에 접속함", line, f"`trust`는 확인하지 않는다는 뜻입니다. {'인터넷의 누구나' if anywhere else '이 주소에 있는 누구나'} 아무 이름이나 대고 접속하고, `postgres`라고 하면 관리자가 됩니다. 관리자는 서버에서 명령도 실행할 수 있습니다(`COPY … TO PROGRAM`).",
                    "앱 서버의 주소와 앱의 계정만 적고 비밀번호를 확인합니다.", good, "access")
        elif way == "trust":
            out.add("낮음", "이 컴퓨터의 누구나 관리자로 접속함", line, "같은 서버에 있는 다른 프로그램이 뚫리면, 비밀번호 없이 `postgres`로 들어옵니다. 혼자 쓰는 개발용 컴퓨터라면 괜찮습니다.", "서버의 계정과 이름이 같을 때만 들여보냅니다.", "local  all  all  peer\nhost   all  all  127.0.0.1/32  scram-sha-256", "access")
        elif way == "password" and kind != "hostssl" and not here:
            out.add("중간", "비밀번호를 그대로 보냄", line, "`password`는 비밀번호를 바꾸지 않고 보냅니다. 사이에서 엿보면 그대로 읽힙니다.", "`scram-sha-256`과 `hostssl`을 씁니다.", good, "")
        elif way == "ident" and not here:
            out.add("중간", "접속한 컴퓨터의 말을 그대로 믿음", line, "누구인지를 접속해 온 컴퓨터에 물어봅니다. 그 컴퓨터의 주인은 아무 이름이나 답할 수 있습니다.", "비밀번호로 확인합니다.", good, "access")
        elif anywhere and way in ("md5", "password", "scram-sha-256"):
            out.add("중간" if who in ("all", "postgres") else "낮음", "어디서든 데이터베이스에 접속해 볼 수 있음", line, "비밀번호만 맞히면 됩니다. " + ("관리자 계정 `postgres`도 대상입니다. " if who in ("all", "postgres") else "") + "포트가 인터넷에 열려 있는지는 방화벽까지 봐야 압니다.", "앱 서버의 주소만 적습니다.", good, "brute")
        elif way == "md5" and not here:
            out.add("낮음", "오래된 비밀번호 방식을 씀", line, "저장된 MD5 값이 새면, 비밀번호를 풀지 않고 그 값만으로 접속할 수 있습니다. PostgreSQL 18부터는 쓰지 말라고 알려 줍니다.", "`password_encryption`을 `scram-sha-256`으로 하고 비밀번호를 다시 정합니다.", good, "storage")


def check_pg(text, out):
    found = settings(text, r"[ \t]*=[ \t]*|[ \t]+", "#")
    line, value = found.get("listen_addresses", (0, "localhost"))
    wide = any(a.strip() in ("*", "0.0.0.0", "::") for a in value.split(","))
    if wide and found.get("ssl", (0, "off"))[1].lower() not in ON:
        out.add("중간", "모든 주소에서 암호화 없이 기다림", line, "데이터베이스의 비밀번호와 자료가 네트워크를 그대로 지나갑니다. 누가 들어올 수 있는지는 `pg_hba.conf`가 정합니다.", "앱 서버와 이어진 안쪽 주소만 적고 TLS를 켭니다.", "listen_addresses = 'localhost, 10.0.0.10'\nssl = on", "access")
    elif wide:
        out.add("낮음", "모든 주소에서 기다림", line, "인터넷에 닿는 주소가 있다면 거기에서도 기다립니다. 누가 들어올 수 있는지는 `pg_hba.conf`가 정합니다.", "앱 서버와 이어진 안쪽 주소만 적습니다.", "listen_addresses = 'localhost, 10.0.0.10'", "access")
    line, value = found.get("password_encryption", (0, ""))
    if value.lower() in ("md5", "on"):
        out.add("낮음", "비밀번호를 MD5로 저장함", line, "저장된 값이 새면, 비밀번호를 풀지 않고 그 값만으로 접속할 수 있습니다.", "바꾼 뒤에 비밀번호를 다시 정해야 새 방식으로 저장됩니다.", "password_encryption = 'scram-sha-256'", "storage")


# ---- MySQL, MariaDB ----

def check_my(text, out):
    part, found = "", {}
    for no, row in enumerate(text.split("\n"), 1):
        row = row.strip()[:3000]
        if m := re.fullmatch(r"\[([\w.-]{1,60})\]", row):
            part = "server" if re.match(r"(?:mysqld|mariadbd|mariadb|server)(?:[-_][\d.]+|_safe)?\Z", m[1]) else "client"
        elif row and row[0] not in "#;!":
            name, equal, value = row.partition("=")
            name = name.strip().lower().replace("_", "-").removeprefix("loose-")
            if name.startswith("skip-") and name[5:] in ("name-resolve", "networking"):
                continue
            found[part, name] = (no, value.split(" #")[0].strip().strip("\"'"), bool(equal))
            if name == "password" and value.strip():
                out.problems.secrets.add(value.split(" #")[0].strip().strip("\"'"))
    get = lambda name, part="server": found.get((part, name), (0, "", False))  # noqa: E731
    line, value, equal = get("skip-grant-tables")
    if line and (not equal or value.lower() in ON):
        out.add("높음", "아무나 비밀번호 없이 관리자가 됨", line, "비밀번호를 잊었을 때 잠깐 쓰는 설정입니다. 켜져 있는 동안은 계정과 권한을 하나도 확인하지 않습니다.", "비밀번호를 다시 정한 뒤 이 줄을 지우고 다시 켭니다.", "# skip-grant-tables 줄을 지움", "access")
    line, value, equal = get("local-infile")
    if line and (not equal or value.lower() in ON):
        out.add("중간", "접속한 프로그램의 파일을 읽게 함", line, "SQL 인젝션이 되면 `LOAD DATA LOCAL INFILE`로 웹 서버의 파일까지 표에 넣어 읽어 갈 수 있습니다.", "끕니다.", "local-infile = 0", "sqli")
    line, value, equal = get("secure-file-priv")
    if line and not value:
        out.add("중간", "서버의 아무 파일이나 읽고 씀", line, "값을 비우면 폴더 제한이 사라집니다. SQL 인젝션이 되면 `INTO OUTFILE`로 웹 폴더에 파일을 만들 수 있습니다.", "파일을 주고받을 폴더 하나만 정하거나 `NULL`로 막습니다.", "secure-file-priv = /var/lib/mysql-files", "sqli")
    line, value, _equal = get("bind-address")
    if value in ("0.0.0.0", "*", "::"):
        out.add("중간", "데이터베이스가 모든 주소에서 기다림", line, "인터넷에 닿는 주소가 있다면 누구나 비밀번호를 맞혀 볼 수 있습니다. 열려 있는지는 방화벽까지 봐야 압니다.", "앱과 같은 서버라면 127.0.0.1, 아니면 앱 서버와 이어진 안쪽 주소만 적습니다.", "bind-address = 127.0.0.1", "brute")
    line, value, _equal = get("user")
    if value == "root":
        out.add("중간", "관리자 권한으로 돌림", line, "데이터베이스가 뚫리면 서버 전체를 빼앗깁니다.", "전용 사용자로 돌립니다.", "user = mysql", "")
    line, value, _equal = get("password", "client")
    if value:
        out.add("낮음", "비밀번호를 설정 파일에 적음", line, "이 파일을 읽을 수 있는 사람은 모두 데이터베이스에 들어갑니다. 저장소에 올라가면 지워도 기록에 남습니다.", "홈 폴더의 `~/.my.cnf`에 두고 나만 읽게 하거나(`chmod 600`), `mysql_config_editor`를 씁니다.", "chmod 600 ~/.my.cnf", "")


# ---- MongoDB ----

def check_mongo(text, out):
    at = {m[1]: (text.count("\n", 0, m.start(1)) + 1, m[2].split(" #")[0].strip().strip("\"'")) for m in re.finditer(r"^[ \t]+(bindIp|bindIpAll|authorization|port):[ \t]*([^\n]{1,300})", text, re.M)}
    line, value = at.get("bindIp", (0, "127.0.0.1"))
    if at.get("bindIpAll", (0, ""))[1].lower() == "true":
        line, value = at["bindIpAll"][0], "0.0.0.0"
    exposed, locked = not all(loopback(a.strip()) for a in value.split(",")), at.get("authorization", (0, ""))[1] == "enabled" or "keyFile:" in re.sub(r"#[^\n]*", "", text)
    good = "net:\n  port: 27017\n  bindIp: 127.0.0.1,10.0.0.10\nsecurity:\n  authorization: enabled"
    if exposed and not locked:
        out.add("높음", "비밀번호 없이 누구나 접속함", line, "다른 컴퓨터의 접속을 받으면서 로그인을 켜지 않았습니다. 인터넷에 열린 MongoDB는 몇 시간 안에 자료가 지워지고 돈을 달라는 쪽지가 남곤 합니다.", "관리자 계정을 만든 뒤 `authorization`을 켭니다.", good, "access")
    elif not locked and "authorization" in at:
        out.add("낮음", "로그인 없이 씀", at["authorization"][0], "같은 서버의 다른 프로그램이 뚫리면 자료를 모두 읽습니다.", "계정을 만든 뒤 켭니다.", good, "access")


# ---- Squid ----

SQUID = re.compile(r"^http_access[ \t]+(?:allow|deny)[ \t]+\S", re.M)
ANYONE = {"all", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "::/0"}
SQUID_GOOD = "http_access deny CONNECT !SSL_ports\nhttp_access deny to_localhost\nhttp_access deny to_linklocal\nhttp_access allow localnet\nhttp_access deny all"


def check_squid(text, out):
    """http_access는 위에서부터 보고 처음 맞은 줄만 따른다. 모두 맞지 않으면 마지막 줄의 반대로 한다(Squid 6.14로 확인)."""
    lists, rules, ports = {"all": ("src", ["all"])}, [], []
    for no, row in enumerate(text.split("\n"), 1):
        words = re.split(r"[ \t]#", row)[0].split()
        if len(words) < 2 or words[0][0] == "#":
            continue
        if words[0] == "acl" and len(words) > 3:
            kind, old = words[2], lists.get(words[1], ("", []))[1]
            lists[words[1]] = (kind, old + [w for w in words[3:] if not w.startswith("-")])
            if kind == "port" and re.search(r"ssl", words[1], re.I):
                ports += [(no, w) for w in words[3:]]
        elif words[0] == "http_access" and len(words) > 2:
            rules.append((no, words[1], words[2:]))
        elif words[0] == "http_port":
            lists.setdefault(":ports", ("", []))[1].append(words[1])
    if not rules:
        return
    opened = [p for p in lists.get(":ports", ("", ["3128"]))[1] if not loopback(p.rpartition(":")[0]) or ":" not in p]

    def everyone(names):
        """누가 보냈는지 가리지 않는 줄인가."""
        return all(lists.get(n, ("?",))[0] in ("port", "method", "proto", "time") or n in ("CONNECT",) or lists.get(n, ("", []))[0] == "src" and ANYONE & set(lists[n][1]) for n in names)

    def own(names):
        return bool({"localhost", "manager"} & set(names)) or any(lists.get(n, ("", []))[0] == "src" and all(loopback(a.partition("/")[0]) for a in lists[n][1]) for n in names)

    shut = {"connect": 0, "local": 0}
    end = 0
    for no, way, names in rules:
        if end:
            out.add("중간", "뒤에 적은 규칙은 쓰이지 않음", no, f"Squid는 위에서부터 보고 처음 맞은 줄만 따릅니다. {end}행이 모든 요청에 맞으므로 여기까지 오지 않습니다.", f"이 줄을 {end}행보다 앞으로 옮깁니다.", SQUID_GOOD, "access")
            continue
        if way == "deny":
            if names[0] == "CONNECT" and len(names) == 2 and names[1].startswith("!") or names == ["CONNECT"]:
                shut["connect"] = no
            if names == ["to_localhost"] or len(names) == 1 and lists.get(names[0], ("", []))[0] == "dst" and any(a.startswith("127.") for a in lists[names[0]][1]):
                shut["local"] = no
        elif not own(names):
            if everyone(names) and opened:
                out.add("높음", "누구나 쓰는 프록시", no, "누가 보냈는지 가리지 않고 들어줍니다. 방화벽이 한 번만 열려도 온 세상이 이 서버의 이름으로 다른 곳을 공격하고, 안쪽 서버에도 들어갑니다.", "쓸 수 있는 주소만 `acl localnet src`로 적어 허용하고, 마지막 줄은 `http_access deny all`로 둡니다.", SQUID_GOOD, "ssrf")
            missing = [name for name, no in shut.items() if not no]
            later = [n for n, w, names2 in rules if n > no and w == "deny" and (names2[0] == "CONNECT" or names2 == ["to_localhost"])]
            if missing and not shut.get("told"):
                shut["told"] = no
                out.add("중간", "막기 전에 먼저 허용함", no, "이 줄에 맞은 요청은 아래를 보지 않고 통과합니다. " + ("`CONNECT`로 아무 포트에나 통로를 열 수 있어, 방화벽이 막은 SSH나 원격 데스크톱도 나갑니다. " if "connect" in missing else "") + ("`127.0.0.1`을 적으면 프록시 서버 자신의 관리 화면에 닿습니다. " if "local" in missing else "") + (f"{', '.join(f'{n}행' for n in later)}에 막는 줄이 있지만 여기까지 오지 않습니다." if later else ""),
                        "막는 줄을 모두 위에 두고 허용하는 줄을 그 뒤에 둡니다.", SQUID_GOOD, "ssrf")
        if names == ["all"]:
            end = no
    if not end and rules[-1][1] == "deny" and opened:
        out.add("높음", "마지막에 모두 막는 줄이 없음", rules[-1][0], "맞는 줄이 하나도 없으면 Squid는 마지막 줄의 반대로 합니다. 마지막이 `deny`이므로 목록에 없는 사람의 요청을 모두 들어줍니다.", "맨 끝에 `http_access deny all`을 적습니다.", SQUID_GOOD, "access")
    risky = [(no, w) for no, w in ports if not re.fullmatch(r"443|8443|563", w)]
    for no in dict.fromkeys(no for no, _w in risky):
        out.add("중간", "HTTPS가 아닌 포트로 통로를 열어 줌", no, f"{', '.join(w for n, w in risky if n == no)}번으로도 `CONNECT`를 받습니다. 프록시는 그 안을 들여다보지 못하므로 어디로 무엇이 나가는지 알 수 없습니다.", "443만 남깁니다. 원격 접속은 VPN처럼 따로 관리하는 길로 다닙니다.", "acl SSL_ports port 443", "")
