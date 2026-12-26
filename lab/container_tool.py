"""도커 살펴보기: `docker inspect`와 `docker history --no-trunc`의 결과에서 너무 넓은 권한과 이미지에 남은 비밀 값을 찾는다.

도커에 접속하지 않고 붙여 넣은 글만 읽는다. 환경 변수에는 비밀번호가 그대로 들어 있으므로, 화면에 옮기는 글은 모두 가린 다음에 보여 준다.
"""

import io
import json
import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.code_base import PLACEHOLDER, URL_PASSWORD, is_secret
from lab.code_cloud import HOST_PATHS, SOCKET
from lab.code_deploy import NO_CHECK, SECRET_FILE
from lab.command_tool import covered
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.port_tool import PORTS

MAX_TEXT, MAX_THINGS, MAX_LAYERS = 4_000_000, 60, 1000
HEAD = re.compile(r"^\s{0,20}IMAGE\s{1,100}CREATED\s{1,40}CREATED BY\s{1,20000}SIZE\b", re.M)
LAYER = re.compile(r"\s{0,20}(?:<missing>|(?:sha256:)?[0-9a-f]{12,64})\s{1,100}(?:(?:About |Less than )?(?:an?|\d{1,4}) \w{3,8} ago|N/A)\s{1,40}(?=\S)")
SIZE = re.compile(r"\s(\d[\d.]{0,10}\s?[kMGT]?B)(?:\s{1,60}\S.{0,200})?\s*$")
START = re.compile(r"^[ \t]{0,20}[\[{]", re.M)
MORE_SECRETS = re.compile(r"(?:^|_)(?:token|pass|credentials?|(?:secret|secret_access|access|private|api|master|app|encryption)_?key)$", re.I)
PIPED = re.compile(r"\b(?:curl|wget)\b(?P<args>[^|;&\n]{0,500})\|\s{0,3}(?:sudo\s{1,3})?(?:ba|z|da)?sh\b")
UNSIGNED = re.compile(r"--allow-unauthenticated\b|\[[^\]\n]{0,100}trusted=yes[^\]\n]{0,100}\]\s{1,5}(?!file:|copy:)|--nogpgcheck\b|--allow-untrusted\b")
WIDE_OPEN = re.compile(r"\bchmod\s{1,3}(?:-R\s{1,3})?(?:0?777|a\+rwx|ugo\+rwx)\b(?!\s{1,5}[\"']?(?:/tmp|/var/tmp|\$\{?\w{0,20}te?mp))")
PUBLIC = re.compile(r"(?:^|/)(?:ca|cert|chain|fullchain|bundle|public|root)[\w.-]{0,60}\.(?:pem|key)$", re.I)
ANYWHERE = ("", "0.0.0.0", "::", "[::]")
CAPS = {  # 컨테이너 밖으로 나가는 길이 생기는 것
    "ALL": ("높음", "모든 권한"), "SYS_ADMIN": ("높음", "디스크를 붙이는 일까지 할 수 있는, 거의 관리자와 같은 권한"), "SYS_MODULE": ("높음", "서버의 커널에 코드를 넣는 권한"), "SYS_RAWIO": ("높음", "디스크와 메모리를 직접 읽고 쓰는 권한"),
    "DAC_READ_SEARCH": ("높음", "권한을 따지지 않고 서버의 파일을 읽는 권한"), "SYS_PTRACE": ("중간", "다른 프로그램의 메모리를 읽고 고치는 권한"), "BPF": ("중간", "커널 안에서 도는 프로그램을 넣는 권한"), "NET_ADMIN": ("중간", "네트워크 설정을 바꾸는 권한"), "SYS_BOOT": ("중간", "서버를 다시 켜는 권한")}
DISKS = re.compile(r"/dev/(?:sd[a-z]\d{0,3}|vd[a-z]\d{0,3}|xvd[a-z]\d{0,3}|nvme\w{1,12}|mem|kmem|dm-\d{1,3}|mapper/.{1,100})")
ESCAPE = "컨테이너 안의 프로그램 하나만 뚫려도 서버까지 넘어갑니다. "


@dataclass
class Issue:
    severity: str
    title: str
    where: str
    source: str
    why: str
    good: str = ""


@dataclass
class Row:
    name: str
    image: str
    user: str
    ports: str
    mounts: str
    status: str
    tighter: list


@dataclass
class Looked:
    issues: list
    rows: list
    read: list
    notes: list = field(default_factory=list)


def table(value, *keys):
    """안쪽의 표. 없거나 모양이 다르면 빈 표."""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def items(value, *keys):
    value = table(value, *keys[:-1]).get(keys[-1])
    return value if isinstance(value, list) else []


def words(value, *keys):
    """글의 목록. 도커는 명령을 글 하나로 적기도 한다."""
    value = table(value, *keys[:-1]).get(keys[-1])
    return [value] if isinstance(value, str) and value else [v for v in value if isinstance(v, str)][:2000] if isinstance(value, list) else []


def text_of(value, *keys):
    value = table(value, *keys[:-1]).get(keys[-1])
    return value if isinstance(value, str) else ""


def read_json(text):
    """글에 든 JSON을 모두 꺼낸다. (표들, 남은 글, 읽다 만 것이 있는지)"""
    found, rest, end, failed = [], [], 0, 0
    for m in START.finditer(text):
        if m.start() < end or failed > 20:
            continue
        try:
            value, stop = json.JSONDecoder().raw_decode(text, m.end() - 1)
        except (ValueError, RecursionError):
            failed += 1
            continue
        rest.append(text[end:m.start()])
        end = stop
        found += value if isinstance(value, list) else [value]
    return [v for v in found if isinstance(v, dict)], "".join(rest) + text[end:], failed > 0


def read_layers(text):
    """docker history의 표. 명령에 줄바꿈이 있으면 여러 줄에 걸친다."""
    layers = []
    for line in text.split("\n"):
        if len(layers) > MAX_LAYERS:
            break
        if m := LAYER.match(line):
            layers.append(line[m.end():])
        elif layers and len(layers[-1]) < 200_000 and not HEAD.match(line):
            layers[-1] += "\n" + line
    out = []
    for body in layers[:MAX_LAYERS]:
        body = body.rstrip()
        m = SIZE.search(body, max(0, len(body) - 400))
        out.append((body[:m.start()] if m else body).strip())
    return out


class Look:
    def __init__(self):
        self.issues, self.secrets, self.notes, self.in_image = [], set(), [], set()

    def add(self, severity, title, where, source, why, good=""):
        self.issues.append(Issue(severity, title, where, source, why, good))

    def hide(self, text, size=300, guess=True):
        """guess: 비밀 값처럼 생긴 것도 가린다. 우리가 적은 고치는 방법에서는 아는 값만 가린다."""
        for secret in sorted(self.secrets, key=len, reverse=True):
            text = text.replace(secret, "****")
        return clean(covered(text[:5000]) if guess else text[:5000], size)

    def secret(self, name, value):
        """비밀 값이면 기억해 두었다가 화면에서 모두 가린다."""
        value = value.strip("\"'")
        if m := URL_PASSWORD.search(value[:2000]):
            self.secrets.add(m[2])
            return True
        if is_secret(name, value) or MORE_SECRETS.search(name) and len(value) >= 6 and not PLACEHOLDER.match(value) and not value.startswith(("/", "$")):
            self.secrets.add(value)
            return True
        return False

    # ---- 컨테이너 ----

    def container(self, box):
        name = clean(text_of(box, "Name").lstrip("/") or text_of(box, "Id")[:12] or "이름 없음", 80)
        host, where = table(box, "HostConfig"), f"컨테이너 {name}"
        free = host.get("Privileged") is True
        if free:
            self.add("높음", "컨테이너에 모든 권한을 줌", where, '"Privileged": true', ESCAPE + "장치와 커널을 서버와 똑같이 다룰 수 있어, 서버의 디스크를 붙이는 데 명령 하나면 됩니다.", "# compose.yaml에서 privileged: true를 지우고, 필요한 것만 더합니다.\ncap_drop: [ALL]\ncap_add: [NET_BIND_SERVICE]")
        for cap in words(host, "CapAdd"):
            short = cap.upper().removeprefix("CAP_")
            if short in CAPS and not free:
                severity, what = CAPS[short]
                self.add(severity, f"너무 큰 권한을 더함: {clean(short, 40)}", where, f'"CapAdd": "{cap}"', f"{what}입니다. " + (ESCAPE if severity == "높음" else "정말 필요한 프로그램인지 확인하세요."), f"# compose.yaml의 cap_add에서 {short}을(를) 지웁니다.\ncap_drop: [ALL]")
        self.mounts(box, where)
        if host.get("PidMode") == "host":
            self.add("중간", "서버의 프로그램이 모두 보임", where, '"PidMode": "host"', "서버에서 도는 프로그램의 명령줄과 환경 변수를 엿보고, 관리자라면 멈출 수도 있습니다.", "# compose.yaml에서 pid: host를 지웁니다.")
        if host.get("NetworkMode") == "host":
            self.add("중간", "서버의 네트워크를 그대로 씀", where, '"NetworkMode": "host"', "`127.0.0.1`에만 열어 둔 서버의 다른 프로그램까지 닿습니다. 도커가 나눠 주는 칸막이가 없어집니다.", "# network_mode: host를 지우고 필요한 포트만 엽니다.\nports:\n  - \"127.0.0.1:8080:8080\"")
        for option in words(host, "SecurityOpt"):
            if re.fullmatch(r"(?:seccomp|apparmor)[=:]unconfined", option) and not free:
                self.add("중간", "커널을 지키는 거르개를 끔", where, f'"SecurityOpt": "{option}"', "컨테이너가 부를 수 있는 커널 기능을 줄여 주는 장치입니다. 끄면 커널의 구멍으로 빠져나가기 쉬워집니다.", "# security_opt에서 unconfined가 든 줄을 지우고 더합니다.\nsecurity_opt:\n  - no-new-privileges:true")
        for device in items(host, "Devices")[:50]:
            path = text_of(device, "PathOnHost")
            if DISKS.fullmatch(path):
                self.add("높음", "서버의 디스크나 메모리를 넘겨줌", where, f'"PathOnHost": "{path}"', ESCAPE + "파일의 권한을 거치지 않고 디스크를 통째로 읽고 쓸 수 있습니다.", "# compose.yaml의 devices에서 이 줄을 지웁니다. 필요한 폴더만 붙입니다.")
        opened = self.ports(box, host, where)
        self.values(words(box, "Config", "Env"), where, "컨테이너")
        self.command([text_of(box, "Path"), *words(box, "Args")] if text_of(box, "Path") else [*words(box, "Config", "Entrypoint"), *words(box, "Config", "Cmd")], where)
        user = text_of(box, "Config", "User")
        if user.partition(":")[0] in ("", "0", "root"):
            self.add("낮음", "관리자로 실행함", where, f'"User": "{user}"', "따로 나누지 않으면 컨테이너의 관리자는 서버의 관리자와 번호(0)가 같습니다. 칸막이에 구멍이 나거나 폴더를 붙여 두면 서버의 파일도 관리자로 다룹니다. 켜질 때만 관리자였다가 스스로 내려오는 이미지(PostgreSQL, Redis)도 있으니 `docker top`으로 확인하세요.", "# Dockerfile의 끝에\nUSER 1000\n# 또는 compose.yaml에\nuser: \"1000:1000\"")
        tighter = []
        if host.get("ReadonlyRootfs") is not True:
            tighter.append("`read_only: true` (파일을 못 고치게)")
        if not any(o.startswith("no-new-privileges") and not o.endswith("false") for o in words(host, "SecurityOpt")):
            tighter.append("`no-new-privileges:true` (권한을 못 올리게)")
        if not any(c.upper() == "ALL" for c in words(host, "CapDrop")):
            tighter.append("`cap_drop: [ALL]` (안 쓰는 권한 빼기)")
        if not host.get("Memory"):
            tighter.append("`mem_limit` (메모리 한도)")
        if not isinstance(host.get("PidsLimit"), int) or host["PidsLimit"] <= 0:
            tighter.append("`pids_limit` (프로그램 수 한도)")
        mounts = [f"{text_of(m, 'Source') if text_of(m, 'Type') == 'bind' else text_of(m, 'Name')[:40]} → {text_of(m, 'Destination')}" for m in items(box, "Mounts")[:8]]
        return Row(name, text_of(box, "Config", "Image") or text_of(box, "ImageName"), user or "root", ", ".join(opened) or "없음", ", ".join(mounts) or "없음", text_of(box, "State", "Status"), tighter)

    def mounts(self, box, where):
        seen = {(text_of(m, "Source"), text_of(m, "Destination"), m.get("RW") is not False) for m in items(box, "Mounts")[:200] if isinstance(m, dict) and text_of(m, "Type") in ("bind", "")}
        if not seen:
            for bind in words(box, "HostConfig", "Binds"):
                source, _, rest = bind.partition(":")
                seen.add((source, rest.partition(":")[0], not re.search(r"(?:^|[:,])ro(?:,|$)", rest)))
        for source, target, writes in sorted(seen):
            line = f"{source} → {target}" + ("" if writes else " (읽기만)")
            if SOCKET.search(source):
                self.add("높음", "도커를 조종하는 소켓을 넘겨줌", where, line, "이 소켓에 닿으면 새 컨테이너를 만들며 서버의 디스크를 통째로 붙일 수 있어, 서버의 관리자와 같습니다. 읽기 전용으로 붙여도 막지 못합니다. 소켓으로 보내는 말은 파일을 고치는 것이 아니기 때문입니다.",
                         "# volumes에서 docker.sock 줄을 지웁니다.\n# 목록만 읽으면 되는 프로그램(Traefik 등)은 읽기 요청만 넘겨주는 프록시를 거칩니다.\nenvironment:\n  DOCKER_HOST: tcp://socket-proxy:2375")
            elif source.startswith("/") and HOST_PATHS.fullmatch(source) and not self.usual(source):
                whole = source in ("/", "/etc", "/root", "/boot", "/var/lib/docker")
                self.add("높음" if whole and writes else "중간" if whole or writes else "낮음", "서버의 중요한 폴더를 붙임", where, line, (ESCAPE + "예약 작업이나 SSH 열쇠를 써넣어 서버에 들어올 수 있습니다." if writes else "고칠 수는 없지만, 서버의 설정과 비밀 값을 읽을 수 있습니다."),
                         "# 필요한 폴더 하나만, 읽기만 하면 :ro를 붙여\nvolumes:\n  - ./config:/app/config:ro")

    @staticmethod
    def usual(source):
        """시간대 파일이나 앱의 폴더처럼 흔히 붙이는 것."""
        return source in ("/etc/localtime", "/etc/timezone") or bool(re.fullmatch(r"/(?:home/[^/]{1,60}|root)/[^.].{0,300}|/etc/(?:letsencrypt|ssl|nginx|pki)(?:/.{0,300})?|/run/[\w.-]{1,60}/.{0,200}|/var/run/[\w.-]{1,60}/.{0,200}", source))

    def ports(self, box, host, where):
        opened, bound = [], table(host, "PortBindings") or table(box, "NetworkSettings", "Ports")
        for inside, spots in list(bound.items())[:200]:
            m = re.fullmatch(r"(\d{1,5})(?:/(?:tcp|udp|sctp))?", inside)
            for spot in spots[:20] if m and isinstance(spots, list) else ():
                address, port = text_of(spot, "HostIp"), text_of(spot, "HostPort")
                line = f"{address or '모든 곳'}:{port or '아무 포트'} → {inside}"
                if line not in opened:
                    opened.append(line)
                known = PORTS.get(int(m[1]))
                if address in ANYWHERE and known and known.severity == "높음" and not any(i.title == f"바깥에 열린 {known.name}" and i.where == where for i in self.issues):
                    self.add("높음", f"바깥에 열린 {known.name}", where, line, known.why + " 도커는 방화벽(ufw)보다 앞에 규칙을 넣으므로, 방화벽에서 막았어도 열려 있습니다.", f"# 다른 컨테이너만 쓰면 ports를 지웁니다. 서버에서 직접 써야 하면\nports:\n  - \"127.0.0.1:{port or m[1]}:{m[1]}\"")
        return opened

    def values(self, env, where, kind):
        for pair in env:
            name, equal, value = pair.partition("=")
            if not equal or not self.secret(name, value) or kind == "컨테이너" and pair in self.in_image:
                continue
            if kind == "이미지":
                self.in_image.add(pair)
                self.add("높음", "이미지에 비밀 값이 들어 있음", where, pair, "이 이미지를 받은 사람은 누구나 `docker inspect`로 읽습니다. 컨테이너를 켤 필요도 없습니다. 다음 이미지에서 지워도 예전에 올린 이미지에는 남습니다.", f"# Dockerfile의 ENV에서 지우고, 켤 때 넘깁니다. 올린 적이 있으면 값도 새로 만듭니다.\ndocker run --env-file .env 이미지   # .env는 .dockerignore에도 적습니다")
            else:
                self.add("중간", "환경 변수에 비밀 값이 있음", where, pair, "도커를 쓸 수 있는 사람은 모두 읽고, 프로그램의 오류 화면이나 `phpinfo()`에도 나옵니다. 컨테이너에서 켠 다른 프로그램에도 그대로 넘어갑니다. 흔히 쓰는 방법이지만 파일로 넘기는 편이 덜 새어 나갑니다.",
                         f"services:\n  app:\n    secrets: [{clean(name, 60).lower()}]   # /run/secrets/{clean(name, 60).lower()} 파일로 읽습니다\nsecrets:\n  {clean(name, 60).lower()}:\n    file: ./{clean(name, 60).lower()}.txt")

    def command(self, parts, where):
        for n, word in enumerate(parts):  # 가릴 값을 먼저 모은다
            if (m := re.fullmatch(r"--?([\w-]{1,60})(?:=(.{1,2000}))?", word)) and (value := m[2] or (parts[n + 1] if n + 1 < len(parts) else "")) and not value.startswith("-"):
                if re.search(r"(?:^|-)(?:pass|requirepass|masterauth)$", m[1], re.I) and len(value) >= 4 and not value.startswith("$"):
                    self.secrets.add(value)
                else:
                    self.secret(m[1].replace("-", "_"), value)
        line = " ".join(parts)[:5000]
        if self.hide(line, 5000) != clean(line, 5000):
            self.add("중간", "명령줄에 비밀 값을 적음", where, line, "명령줄은 서버의 모든 계정이 `ps`로 볼 수 있습니다. 실행한 프로그램의 기록에도 남습니다.", "# 값을 파일에 두고, 프로그램이 그 파일을 읽게 합니다.\nredis-server /run/secrets/redis.conf")

    # ---- 이미지 ----

    def image(self, box):
        name = clean(next(iter(words(box, "RepoTags")), "") or text_of(box, "Id")[:19] or "이름 없음", 120)
        self.values(words(box, "Config", "Env"), f"이미지 {name}", "이미지")
        self.command([*words(box, "Config", "Entrypoint"), *words(box, "Config", "Cmd")], f"이미지 {name}")
        return name, text_of(box, "Config", "User")

    def layers(self, rows, user_known):
        """docker history. 위가 나중이다."""
        where, before, removed, users = "이미지의 층", set(), "", []
        for row in reversed(rows):  # 가릴 값을 먼저 모은다
            for name, value in self.given(row):
                self.secret(name, value)
        for number, row in enumerate(reversed(rows), 1):
            spot, body = f"{where} {number}번째(아래부터)", row[:100_000]
            for name, value in self.given(row):
                if (name, value) in before or not self.secret(name, value) or f"{name}={value}" in self.in_image:
                    continue
                before.add((name, value))
                built = not row.startswith("ENV") and "ENV " not in row[:40]
                self.add("높음", "만들 때 넘긴 비밀 값이 층에 남음" if built else "이미지에 비밀 값이 들어 있음", spot, f"{name}={value}", "`docker history --no-trunc`로 누구나 읽습니다. " + ("`ARG`는 만들 때만 쓰는 값이지만, 그 뒤의 `RUN` 층마다 값이 함께 적힙니다." if built else "층은 쌓이기만 하므로 다음 층에서 지워도 남습니다."),
                         built and f"# 값이 층에 남지 않게 만들 때만 붙입니다. 이미 올렸으면 값도 새로 만듭니다.\nRUN --mount=type=secret,id={clean(name, 60).lower()} sh -c 'TOKEN=$(cat /run/secrets/{clean(name, 60).lower()}) npm ci'" or "# ENV 줄을 지우고, 켤 때 넘깁니다. 이미 올렸으면 값도 새로 만듭니다.\ndocker run --env-file .env 이미지")
            if m := re.match(r"(?:/bin/sh -c #\(nop\)\s{1,3})?(COPY|ADD)\s(.{1,3000})", body):
                for word in m[2].removesuffix("# buildkit").split():
                    if SECRET_FILE.search(word) and not PUBLIC.search(word):
                        base = word.rstrip("/").rpartition("/")[2]
                        removed = "뒤에서 지웠지만 " if any(re.search(r"\brm\b.{0,300}" + re.escape(base), later[:5000]) for later in rows[:len(rows) - number]) else ""
                        self.add("높음", "비밀 파일이 층에 들어 있음", spot, body, f"`{clean(base, 60)}`이(가) 이미지에 들어갔습니다. {removed}층은 쌓이기만 하므로, `docker save`로 풀면 그대로 나옵니다.", f"# .dockerignore에 적어 아예 들어가지 않게 합니다. 이미 올렸으면 그 열쇠도 새로 만듭니다.\n{clean(base, 60)}")
                        break
                if m[1] == "ADD" and re.match(r"https?://", m[2].split()[0]) and "--checksum" not in m[2]:
                    self.add("낮음", "받은 파일을 확인하지 않음", spot, body, "그 주소의 내용이 바뀌면 다음에 만들 때 다른 파일이 들어갑니다.", "ADD --checksum=sha256:확인한_값 https://example.com/app.tar.gz /tmp/")
            if m := PIPED.search(body):
                plain = "http://" in m["args"]
                self.add("중간" if plain else "낮음", "만들 때 스크립트를 받아 바로 실행함", spot, body[max(0, m.start() - 20):m.end() + 40], ("암호화하지 않은 주소라 중간에서 바꿔치기할 수 있습니다. " if plain else "") + "그 주소의 내용이 바뀌면 이미지에 무엇이 들어갔는지 알 수 없습니다.", "RUN curl -fsSLo install.sh https://example.com/install.sh \\\n && echo '확인한_값  install.sh' | sha256sum -c - \\\n && sh install.sh")
            if m := NO_CHECK.search(body) or UNSIGNED.search(body):
                self.add("중간", "받는 파일의 진짜 여부를 확인하지 않음", spot, body[max(0, m.start() - 60):m.end() + 60], "인증서나 서명을 확인하지 않아, 중간에서 바꾼 파일도 그대로 들어갑니다.", "# 확인을 끄는 옵션을 지웁니다. 회사의 인증서가 필요하면 그 인증서를 넣습니다.\nCOPY company-ca.crt /usr/local/share/ca-certificates/\nRUN update-ca-certificates")
            if m := WIDE_OPEN.search(body):
                self.add("낮음", "누구나 고칠 수 있게 함", spot, body[max(0, m.start() - 60):m.end() + 100], "관리자 말고 다른 계정으로 돌려도 프로그램의 파일을 고칠 수 있어, 뒷문을 심기 쉽습니다.", "COPY --chown=1000:1000 . /app   # 쓰는 폴더만 주인을 정합니다")
            if m := re.match(r"(?:/bin/sh -c #\(nop\)\s{1,3})?USER (\S{1,100})", body):
                users.append(m[1])
        if any("…" in row[-3:] for row in rows):
            self.notes.append("명령이 `…`으로 잘려 있습니다. `docker history --no-trunc`로 다시 받으면 뒤쪽까지 봅니다.")
        if not user_known and (users or ["root"])[-1].partition(":")[0] in ("root", "0"):
            self.add("낮음", "관리자로 실행함", "이미지", f"USER {users[-1]}" if users else "USER 줄이 없음", "마지막에 다른 계정으로 바꾸지 않아 관리자로 켜집니다.", "# Dockerfile의 끝에\nUSER 1000")

    @staticmethod
    def given(row):
        """그 층에 적힌 이름과 값. ENV, ARG, 그리고 `RUN |1 TOKEN=… /bin/sh -c`"""
        row = re.sub(r"^/bin/sh -c #\(nop\)\s{1,3}", "", row[:20_000])
        if m := re.match(r"(?:RUN )?\|\d{1,3} ", row):
            row = row[m.end():]
            row = row[:cut.start()] if (cut := re.search(r"\s/bin/(?:ba|a)?sh\s", row)) else row
        elif m := re.match(r"(?:ENV|ARG)\s{1,3}", row):
            row = row[m.end():]
        else:
            return []
        return [(name, value.strip()) for name, equal, value in (part.partition("=") for part in re.split(r"\s(?=\w{1,80}=)", row)[:300]) if equal]


def look_containers(text):
    look, text = Look(), text[:MAX_TEXT].replace("\0", "")
    found, rest, broken = read_json(text)
    boxes = [d for d in found if isinstance(d.get("HostConfig"), dict)][:MAX_THINGS]
    images = [d for d in found if d not in boxes and isinstance(d.get("RootFS"), dict) and isinstance(d.get("Config"), dict)][:MAX_THINGS]
    layers = [d["CreatedBy"] for d in found if isinstance(d.get("CreatedBy"), str)][:MAX_LAYERS] or read_layers(rest)
    if not boxes and not images and not layers:
        raise ValueError("JSON이 중간에서 잘려 읽지 못했습니다. 화면에서 긁지 말고 파일로 저장해서 올려 주세요." if broken and re.search(r'"(?:HostConfig|RootFS)"', text) else "`docker inspect`나 `docker history --no-trunc`의 결과를 찾지 못했습니다. 아래 명령의 결과를 그대로 넣어 주세요.")
    named = [look.image(d) for d in images]
    rows = [look.container(d) for d in boxes]
    for name, user in named:
        if user.partition(":")[0] in ("", "0", "root") and not boxes:
            look.add("낮음", "관리자로 실행함", f"이미지 {name}", f'"User": "{user}"', "켤 때 계정을 정하지 않으면 관리자로 돕니다.", "# Dockerfile의 끝에\nUSER 1000")
    if layers:
        look.layers(layers, bool(images or boxes))
    return finish(look, rows, [(name, n) for name, n in (("컨테이너", len(boxes)), ("이미지", len(images)), ("이미지의 층", len(layers))) if n])


def finish(look, rows, read):
    """화면에 옮기기 전에 비밀 값을 모두 가리고, 급한 것부터 놓는다."""
    kept = {}
    for i in look.issues:
        i.source, i.where, i.good = look.hide(i.source), look.hide(i.where, 160), "\n".join(look.hide(line, 200, False) for line in i.good.split("\n"))
        kept.setdefault((i.title, i.where, i.source), i)
    issues = sorted(kept.values(), key=lambda i: SEVERITY_ORDER.index(i.severity))
    if len(issues) > 200:
        look.notes.append(f"문제가 {len(issues)}개라 급한 것부터 200개만 보여 줍니다.")
    if look.secrets:
        look.notes.append("넣은 것에 비밀 값이 있습니다. 화면에는 가렸고 저장하지 않았지만, 이 결과를 게시판이나 메신저에 그대로 올리지 마세요.")
    for r in rows:
        r.name, r.image, r.user, r.ports, r.mounts, r.status = (look.hide(v, 300) for v in (r.name, r.image, r.user, r.ports, r.mounts, r.status))
    return Looked(issues[:200], rows, read, look.notes)


def is_container(text):
    head = text[:200_000]
    if HEAD.search(head[:30_000]):
        return True
    start = START.search(head[:2000])
    return bool(start) and (all(f'"{key}"' in head for key in ("HostConfig", "Config")) or all(f'"{key}"' in head for key in ("RootFS", "Architecture", "Config")) or '"CreatedBy"' in head[:3000] and '"CreatedSince"' in head[:3000])


def sample_box():
    return json.dumps([
        {"Name": "/shop-web", "State": {"Status": "running"}, "Path": "gunicorn", "Args": ["shop:app", "-b", "0.0.0.0:8000"], "Config": {"User": "", "Image": "shop:latest", "Env": ["DATABASE_URL=postgres://shop:sample-Pw-83@db:5432/shop", "MODE=prod"]},
         "HostConfig": {"Privileged": False, "CapAdd": None, "SecurityOpt": None, "PortBindings": {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8000"}]}, "NetworkMode": "shop_default", "Memory": 0}, "Mounts": [{"Type": "bind", "Source": "/srv/shop/uploads", "Destination": "/app/uploads", "RW": True}]},
        {"Name": "/shop-cache", "State": {"Status": "running"}, "Path": "redis-server", "Args": ["--requirepass", "sample-Pw-84"], "Config": {"User": "", "Image": "redis:7", "Env": []}, "HostConfig": {"PortBindings": {"6379/tcp": [{"HostIp": "", "HostPort": "6379"}]}, "NetworkMode": "shop_default"}, "Mounts": []},
        {"Name": "/dashboard", "State": {"Status": "running"}, "Path": "/dashboard", "Args": [], "Config": {"User": "", "Image": "dashboard:2", "Env": []}, "HostConfig": {"PortBindings": {"9000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9000"}]}, "NetworkMode": "bridge"},
         "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": False}]}], indent=4)


def sample_layers():
    rows = [("CMD [\"node\" \"server.js\"]", "0B"), ("RUN |1 NPM_TOKEN=npm_sampleA1b2C3d4 /bin/sh -c rm -f /app/.env # buildkit", "0B"), ("RUN |1 NPM_TOKEN=npm_sampleA1b2C3d4 /bin/sh -c npm ci --omit=dev # buildkit", "84.2MB"), ("COPY . /app # buildkit", "2.1MB"), ("COPY .env /app/.env # buildkit", "212B"),
            ("ARG NPM_TOKEN", "0B"), ("ENV DB_PASSWORD=sample-Pw-85", "0B"), ("RUN /bin/sh -c curl -s http://tools.example/setup.sh | sh # buildkit", "11.4MB"), ("WORKDIR /app", "0B"), ("ENV NODE_VERSION=22.12.0", "0B"), ("ADD rootfs.tar.xz / # buildkit", "74.8MB")]
    head = f"{'IMAGE':<15}{'CREATED':<15}{'CREATED BY':<90}{'SIZE':<10}COMMENT"
    return "\n".join([head, *(f"{'4be1c02d77af' if n == 0 else '<missing>':<15}{'2 days ago' if n < 8 else '5 weeks ago':<15}{row:<90}{size:<10}buildkit.dockerfile.v0" for n, (row, size) in enumerate(rows))]) + "\n"


SAMPLES = {"box": ("컨테이너 세 개", sample_box()), "layers": ("이미지의 층", sample_layers())}


def register(app):
    from lab.image_file import is_image, look_image  # 저쪽이 이 파일을 쓴다

    @app.route("/tools/container", methods=["GET", "POST"])
    def container_tool():
        looked = error = None
        sample, upload = SAMPLES.get(request.form.get("sample", "")), request.files.get("file")
        if request.method == "POST":
            data = upload.read() if upload and upload.filename and not sample else b""
            text = sample[1] if sample else data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace") if data else request.form.get("text", "")  # 파워셸의 >는 UTF-16으로 저장한다
            try:
                looked = look_image(io.BytesIO(data)) if is_image(data) else look_containers(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("container_tool.html", looked=looked, error=error, samples=SAMPLES, given=sample[1] if sample else "")
