"""열린 포트 살펴보기: ss, netstat, lsof, docker ps, nmap의 결과를 붙여 넣으면 바깥에 열린 포트와 위험을 알려 준다.

직접 접속하거나 스캔하지 않는다. 명령의 결과만 읽으므로, 방화벽이 막고 있는지는 알 수 없다.
"""

import ipaddress
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.deep import TOPICS
from lab.pcap_base import SEVERITY_ORDER, clean

MAX_TEXT, MAX_ROWS = 200_000, 2000
SPOT = r"(\[[0-9a-fA-F:.%\w]{2,60}\]|\*|[0-9a-fA-F:.]{2,60}(?:%[\w.-]{1,20})?|localhost):(\d{1,5}|\*)"
SS = re.compile(rf"\s*(?:(tcp|udp)\s+)?(LISTEN|UNCONN)\s+\d+\s+\d+\s+{SPOT}\s+\S+(?:\s+users:\(\(\"([^\"]{{1,80}})\".*)?\s*")
LINUX = re.compile(rf"\s*(tcp|udp)6?\s+\d+\s+\d+\s+{SPOT}\s+(\S+)(?:\s+(LISTEN))?(?:\s+(?:\d+/([^\s:]{{1,80}}):?.*|-))?\s*")
WINDOWS = re.compile(rf"\s*(TCP|UDP)\s+{SPOT}\s+\S+(?:\s+(LISTENING))?(?:\s+(\d{{1,10}}))?\s*")
PROGRAM = re.compile(r"\s*\[([^\]\s]{1,60}\.exe)\]\s*", re.I)
LSOF = re.compile(rf"(\S{{1,80}})\s+\d+\s+\S+\s+\w+\s+IPv[46]\s.*?\s(TCP|UDP)\s+{SPOT}(?:\s+\(LISTEN\))?\s*")
NMAP = re.compile(r"(\d{1,5})/(tcp|udp)\s+open\s+(\S{1,60})(?:\s+(.{1,200}))?\s*")
DOCKER = re.compile(r"(?:(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]{2,60}\]|::):)(\d{1,5})(?:-(\d{1,5}))?->(\d{1,5})(?:-\d{1,5})?/(tcp|udp)")
HOST = re.compile(r"Nmap scan report for (.{1,200})")
EVERYWHERE, NEARBY, MINE = "모든 곳", "정한 주소", "이 컴퓨터만"


@dataclass(frozen=True)
class Known:
    name: str
    severity: str = ""  # 바깥에 열렸을 때의 위험. 빈 글이면 열려 있어도 되는 포트
    why: str = ""
    good: str = ""


DATA = "바깥에서 바로 닿으면 비밀번호를 끝없이 넣어 볼 수 있고, 하나만 뚫려도 자료가 통째로 나갑니다."
OPEN = "처음 설정에는 비밀번호가 없는 경우가 많아, 닿기만 하면 자료를 읽고 지웁니다. 인터넷 전체를 훑어 이런 서버만 찾는 프로그램이 늘 돌고 있습니다."
DEV = "개발용 서버는 오류 화면에 코드를 보여 주거나 코드를 실행하게 해 주기도 합니다. 같은 와이파이의 다른 사람도 열 수 있습니다."
SHARE = "파일 공유는 랜섬웨어가 옮겨 다니는 길로 자주 쓰였습니다. 윈도우는 처음부터 이 포트를 열어 두지만, 방화벽과 공유기가 바깥을 막아 줍니다."
PORTS = {
    21: Known("FTP(파일 전송)", "중간", "비밀번호와 파일이 암호화 없이 지나갑니다.", "# SSH의 sftp를 쓰고 FTP 서버는 끕니다.\nsudo systemctl disable --now vsftpd"),
    22: Known("SSH(원격 접속)", "낮음", "원격으로 관리한다면 열려 있어야 하지만, 비밀번호 로그인은 꺼야 합니다.", "# /etc/ssh/sshd_config.d/10-login.conf\nPasswordAuthentication no\nPermitRootLogin no"),
    23: Known("텔넷(원격 접속)", "높음", "비밀번호와 명령이 암호화 없이 지나갑니다. 공유기와 카메라를 감염시키는 프로그램이 가장 먼저 두드리는 포트입니다.", "# SSH를 쓰고 텔넷은 끕니다.\nsudo systemctl disable --now telnet.socket"),
    25: Known("SMTP(메일)", "낮음", "메일 서버가 아니라면 열려 있을 까닭이 없습니다. 아무나 메일을 보내게 두면 스팸에 쓰입니다."),
    53: Known("DNS", "낮음", "누구의 물음에나 답하면 다른 곳을 공격하는 증폭기로 쓰입니다. 내 네트워크의 물음에만 답하게 합니다."),
    80: Known("HTTP(웹)"), 443: Known("HTTPS(웹)"), 67: Known("DHCP(주소 나눠 주기)"), 68: Known("DHCP(주소 받기)"), 123: Known("NTP(시계 맞추기)"),
    111: Known("rpcbind(NFS가 씀)", "중간", "NFS를 쓰지 않으면 필요 없고, 다른 곳을 공격하는 증폭기로 쓰입니다.", "sudo systemctl disable --now rpcbind.socket rpcbind"),
    135: Known("윈도우 RPC", "낮음", SHARE), 137: Known("NetBIOS 이름", "낮음", SHARE), 138: Known("NetBIOS", "낮음", SHARE), 139: Known("NetBIOS 파일 공유", "낮음", SHARE),
    161: Known("SNMP(장비 살피기)", "중간", "옛 버전은 `public`이라는 흔한 이름만 알면 장비의 정보를 모두 보여 줍니다."),
    445: Known("윈도우 파일 공유(SMB)", "중간", SHARE, "# 관리자 PowerShell. 파일을 나눠 쓰지 않을 때\nNew-NetFirewallRule -DisplayName \"Block SMB\" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Block"),
    873: Known("rsync(파일 맞추기)", "높음", "비밀번호 없이 폴더를 통째로 나눠 주는 설정이 흔합니다."),
    1433: Known("SQL Server", "높음", DATA), 1521: Known("Oracle", "높음", DATA),
    2049: Known("NFS(파일 공유)", "높음", "주소만 보고 믿는 방식이라, 닿기만 하면 파일을 읽고 쓸 수 있는 경우가 많습니다."),
    2375: Known("Docker 원격 조종", "높음", "비밀번호가 없습니다. 닿는 사람은 누구나 컨테이너를 만들어 서버의 root가 됩니다.", "# /etc/docker/daemon.json에서 tcp:// 줄을 지웁니다. 원격으로는 SSH를 씁니다.\ndocker context create far --docker host=ssh://me@server"),
    2379: Known("etcd", "높음", "쿠버네티스의 비밀 값이 모두 들어 있는 저장소입니다. 인증서 확인을 켜고 제어 서버끼리만 닿게 합니다."),
    3000: Known("개발용 웹 서버", "중간", DEV), 5000: Known("개발용 웹 서버(Flask)", "중간", DEV), 5173: Known("개발용 웹 서버(Vite)", "중간", DEV),
    8000: Known("개발용 웹 서버", "중간", DEV), 8080: Known("웹 서버나 관리 화면", "중간", DEV), 4200: Known("개발용 웹 서버(Angular)", "중간", DEV),
    3306: Known("MySQL, MariaDB", "높음", DATA, "# /etc/mysql/conf.d/bind.cnf\n[mysqld]\nbind-address = 127.0.0.1"),
    3389: Known("윈도우 원격 데스크톱", "높음", "비밀번호를 맞히면 화면째로 넘어갑니다. 랜섬웨어가 들어오는 가장 흔한 길 가운데 하나입니다.", "# VPN 안에서만 닿게 하고, 쓰지 않으면 끕니다(관리자 PowerShell).\nSet-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 1"),
    4444: Known("정해진 쓰임이 없음", "중간", "침투 도구가 기본으로 쓰는 번호입니다. 직접 켠 프로그램이 아니라면 무엇인지 꼭 확인하세요."),
    5353: Known("mDNS(가까운 기기 찾기)"), 1900: Known("SSDP(가까운 기기 찾기)"), 5355: Known("LLMNR(가까운 이름 찾기)"),
    5432: Known("PostgreSQL", "높음", DATA, "# postgresql.conf\nlisten_addresses = 'localhost'"),
    5900: Known("VNC(화면 조종)", "높음", "비밀번호가 짧거나 없는 경우가 많고, 화면이 암호화 없이 지나갑니다. SSH 터널 안에서만 씁니다."),
    5984: Known("CouchDB", "높음", OPEN), 6379: Known("Redis", "높음", OPEN, "# /etc/redis/redis.conf\nbind 127.0.0.1 -::1\nprotected-mode yes\nrequirepass 긴_난수"),
    8888: Known("주피터 노트북이나 관리 화면", "높음", "주피터는 화면에서 코드를 실행하는 프로그램이라, 토큰 없이 열리면 서버를 내준 것과 같습니다.", "jupyter lab --ip=127.0.0.1"),
    9200: Known("Elasticsearch", "높음", OPEN, "# elasticsearch.yml\nnetwork.host: 127.0.0.1\nxpack.security.enabled: true"),
    10250: Known("쿠버네티스 kubelet", "높음", "인증 없이 열리면 컨테이너 안에서 명령을 실행할 수 있습니다."),
    11211: Known("Memcached", "높음", OPEN + " 다른 곳을 공격하는 증폭기로도 쓰입니다.", "# /etc/memcached.conf\n-l 127.0.0.1\n-U 0"),
    27017: Known("MongoDB", "높음", OPEN, "# /etc/mongod.conf\nnet:\n  bindIp: 127.0.0.1\nsecurity:\n  authorization: enabled"),
}
PLAIN = Known("정해진 쓰임이 없음")


@dataclass
class Row:
    port: int
    proto: str
    scope: str
    program: str = ""
    inner: int = 0  # 컨테이너 안쪽의 포트
    source: str = ""  # docker, nmap이면 설명이 달라진다
    last: int = 0  # 이어진 포트를 한꺼번에 연 경우 끝 번호

    @property
    def known(self):
        return PORTS.get(self.inner or self.port, PLAIN)

    @property
    def shown(self):
        return f"{self.port}{f'-{self.last}' if self.last else ''}/{self.proto}"


@dataclass
class Issue:
    severity: str
    title: str
    source: str
    why: str
    good: str = ""


@dataclass
class Looked:
    rows: list
    issues: list
    notes: list = field(default_factory=list)


def scope_of(address):
    address = address.strip("[]").partition("%")[0]
    if address in ("*", "", "::", "0.0.0.0"):
        return EVERYWHERE
    if address == "localhost":
        return MINE
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return MINE if ip.is_loopback else EVERYWHERE if ip.is_unspecified else NEARBY


def read_row(text):
    """한 줄에서 찾은 포트들."""
    if "->" in text:
        name = text.split()[-1]
        name = "" if "->" in name or "/" in name else name
        return [Row(int(m[2]), m[5], scope_of(m[1]), name, int(m[4]), "docker", int(m[3] or 0)) for m in DOCKER.finditer(text)]
    if m := SS.fullmatch(text):
        return [Row(int(m[4]), m[1] or ("tcp" if m[2] == "LISTEN" else "udp"), scope_of(m[3]), m[5] or "")] if m[4] != "*" else []
    if m := LINUX.fullmatch(text):
        # UDP에는 듣는 상태가 없어, 상대 주소가 비었는지로 가린다.
        if m[3] != "*" and (m[5] or m[1] == "udp" and m[4].endswith(":*")):
            return [Row(int(m[3]), m[1], scope_of(m[2]), m[6] or "")]
        return []
    if m := WINDOWS.fullmatch(text):
        if m[3] != "*" and (m[4] or m[1] == "UDP"):
            return [Row(int(m[3]), m[1].lower(), scope_of(m[2]), f"PID {m[5]}" if m[5] else "")]
        return []
    if (m := LSOF.fullmatch(text)) and m[4] != "*":
        return [Row(int(m[4]), m[2].lower(), scope_of(m[3]), m[1])]
    if m := NMAP.fullmatch(text):
        return [Row(int(m[1]), m[2], EVERYWHERE, " ".join(filter(None, (m[3], m[4]))), 0, "nmap")]
    return []


def judge(row):
    known = row.known
    if row.scope == MINE or not known.severity:
        return None
    where = {"nmap": "스캔한 곳에서 닿습니다.", "docker": "도커가 바깥에 열었습니다."}.get(
        row.source, "모든 주소에서 오는 접속을 받습니다." if row.scope == EVERYWHERE else "이 컴퓨터의 네트워크 주소로 오는 접속을 받습니다.")
    good, why = known.good, f"{where} {known.why}"
    if row.source == "docker":
        why += " 도커가 연 포트는 `ufw`의 막는 규칙을 건너뛰므로, 방화벽을 켰어도 열려 있을 수 있습니다."
        inner = row.inner or row.port
        good = f"docker run -p 127.0.0.1:{row.port}:{inner} ...\n# compose.yml\nports:\n  - \"127.0.0.1:{row.port}:{inner}\""
    elif known.why is DEV:
        good = "flask run --host 127.0.0.1\nnpm run dev -- --host 127.0.0.1"
    elif not good and known.severity != "낮음":
        good = f"sudo ufw deny {row.port}/{row.proto}  # 리눅스\nNew-NetFirewallRule -DisplayName \"Block {row.port}\" -Direction Inbound -Protocol {row.proto.upper()} -LocalPort {row.port} -Action Block  # 윈도우"
    return Issue(known.severity, f"{known.name} 포트가 열려 있음", f"{row.shown} {row.program}".strip(), why, good)


def look_ports(text: str) -> Looked | None:
    rows, notes, hosts = {}, [], []
    before = None
    for line in text[:MAX_TEXT].splitlines()[:MAX_ROWS]:
        line = line.rstrip()[:1000]
        if (m := PROGRAM.fullmatch(line)) and before:  # netstat -ab는 프로그램 이름을 다음 줄에 적는다
            before.program = m[1]
            continue
        if m := HOST.match(line):
            hosts.append(clean(m[1], 100))
        try:
            found = [r for r in read_row(line) if 0 < r.port < 65536]
        except ValueError:
            continue
        for row in found:
            row.program = clean(row.program, 80)
            key = row.port, row.proto, row.scope, row.source
            old = rows.setdefault(key, row)  # IPv4와 IPv6로 두 번 나오는 것은 하나로 본다
            old.program = old.program or row.program
            before = old
    if not rows:
        return None
    everything = sorted(rows.values(), key=lambda r: ((EVERYWHERE, NEARBY, MINE).index(r.scope), r.port, r.proto))
    issues = sorted(filter(None, map(judge, everything)), key=lambda i: SEVERITY_ORDER.index(i.severity))
    if len(set(hosts)) > 1:
        notes.append("nmap 결과에 컴퓨터가 여러 대 있습니다. 어느 것의 포트인지는 원래 결과에서 확인하세요.")
    if any(r.source != "nmap" for r in everything):
        notes.append("여기에 '모든 곳'이라고 나와도 방화벽이나 공유기가 막고 있을 수 있습니다. 필요 없는 것은 방화벽에 기대지 말고 프로그램에서 닫는 편이 확실합니다.")
    return Looked(everything, issues, notes)


def is_port_list(text: str) -> bool:
    rows = [row.rstrip()[:1000] for row in text[:20_000].splitlines() if row.strip()][:30]
    good = 0
    for row in rows:
        try:
            good += bool(read_row(row))
        except ValueError:
            pass
    return good > 0 and good * 4 >= len(rows)


SAMPLES = {
    "ss": ("리눅스 서버", """\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*     users:(("systemd-resolve",pid=601,fd=13))
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*     users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      511          0.0.0.0:443       0.0.0.0:*     users:(("nginx",pid=930,fd=6))
tcp   LISTEN 0      511          0.0.0.0:6379      0.0.0.0:*     users:(("redis-server",pid=944,fd=6))
tcp   LISTEN 0      244        127.0.0.1:5432      0.0.0.0:*     users:(("postgres",pid=951,fd=5))
tcp   LISTEN 0      128             [::]:22           [::]:*     users:(("sshd",pid=812,fd=4))
"""),
    "docker": ("도커", """\
CONTAINER ID   IMAGE         COMMAND                  CREATED      STATUS      PORTS                                         NAMES
3f2a9c1b7d10   mysql:8.4     "docker-entrypoint.s…"   2 days ago   Up 2 days   0.0.0.0:3306->3306/tcp, [::]:3306->3306/tcp   shop-db
8b1d5e6f7a21   shop-web:12   "gunicorn app:app"       2 days ago   Up 2 days   127.0.0.1:8000->8000/tcp                      shop-web
"""),
    "windows": ("윈도우", """\
활성 연결

  프로토콜  로컬 주소              외부 주소              상태            PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1180
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1322
  TCP    127.0.0.1:5000         0.0.0.0:0              LISTENING       20412
"""),
}


def register(app):
    @app.route("/tools/ports", methods=["GET", "POST"])
    def port_tool():
        looked = error = None
        sample = SAMPLES.get(request.form.get("sample", ""))
        text = sample[1] if sample else request.form.get("text", "")
        if request.method == "POST":
            looked = look_ports(text)
            if not looked:
                error = "듣고 있는 포트를 찾지 못했습니다. 아래 명령의 결과를 제목 줄까지 그대로 붙여 넣어 주세요."
        return render_template("port_tool.html", looked=looked, error=error, samples=SAMPLES, topics=TOPICS, given=text if sample else "")
