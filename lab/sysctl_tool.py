"""리눅스의 sysctl 설정(/etc/sysctl.conf, /etc/sysctl.d/*.conf)과 /etc/fstab에서 약해진 커널·네트워크 설정, 실행이 허용된 임시 폴더를 찾는다.

적힌 값만 본다. 적혀 있지 않은 것은 배포판의 기본값이고, 기본값은 판마다 달라서 여기서 정하지 않는다.
확인한 기준: 커널 문서(kernel.org의 sysctl 설명)와 CIS 리눅스 벤치마크의 권장값.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.ssh_tool import Finding
from lab.sent import sent_text

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
SYSCTL = re.compile(r"^[ \t]*([a-z][a-z0-9_./\-]{0,120})[ \t]*=[ \t]*([^\n#;]{0,200}?)[ \t]*(?:[#;][^\n]{0,200})?$", re.M)
FSTAB = re.compile(r"^[ \t]*([^\s#]{1,300})[ \t]+(/[^\s#]{0,300})[ \t]+([^\s#]{1,40})[ \t]+([^\s#]{1,400})", re.M)
MAX_LISTED = 15
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")

# 이름 → (값, 뜻, 심각도, 이유, 할 일). 값이 정확히 같을 때만 알린다.
WEAK = [
    ("kernel.randomize_va_space", "0", HIGH, "주소 배치를 무작위로 하지 않아서 메모리 공격이 쉬워집니다.", "2로 바꾸세요(전체 무작위 배치)."),
    ("kernel.randomize_va_space", "1", MIDDLE, "스택과 공유 라이브러리만 무작위입니다. 힙이 빠져 있습니다.", "2로 바꾸세요."),
    ("kernel.yama.ptrace_scope", "0", MIDDLE, "같은 사용자의 모든 프로세스에 디버깅으로 붙을 수 있습니다.", "1 이상으로 두세요."),
    ("kernel.kptr_restrict", "0", MIDDLE, "커널 주소가 일반 사용자에게 보입니다. 공격자가 주소를 알아내는 데 씁니다.", "1 이상으로 두세요."),
    ("kernel.dmesg_restrict", "0", LOW, "일반 사용자가 커널 메시지를 읽을 수 있습니다.", "1로 두세요."),
    ("fs.suid_dumpable", "1", MIDDLE, "권한 높은 프로그램의 메모리 덤프가 일반 사용자에게 남을 수 있습니다.", "0으로 두세요."),
    ("fs.suid_dumpable", "2", MIDDLE, "권한 높은 프로그램의 메모리 덤프가 남을 수 있습니다.", "0으로 두세요."),
    ("fs.protected_symlinks", "0", MIDDLE, "다른 사람의 링크를 따라가서 파일을 쓰는 공격을 막지 않습니다.", "1로 두세요."),
    ("fs.protected_hardlinks", "0", MIDDLE, "다른 사람의 파일에 하드 링크를 만들어 권한을 얻는 공격을 막지 않습니다.", "1로 두세요."),
    ("net.ipv4.conf.all.accept_redirects", "1", MIDDLE, "경로 재지정 메시지를 받아들여 트래픽이 가로채일 수 있습니다.", "0으로 두세요."),
    ("net.ipv6.conf.all.accept_redirects", "1", MIDDLE, "경로 재지정 메시지를 받아들여 트래픽이 가로채일 수 있습니다.", "0으로 두세요."),
    ("net.ipv4.conf.all.accept_source_route", "1", MIDDLE, "보낸 쪽이 정한 경로로 패킷이 들어올 수 있습니다.", "0으로 두세요."),
    ("net.ipv4.conf.all.rp_filter", "0", LOW, "돌아갈 수 없는 주소에서 온 패킷을 거르지 않습니다.", "1 또는 2로 두세요."),
    ("net.ipv4.tcp_syncookies", "0", LOW, "연결 시도 폭주(SYN 공격)에 대한 방어가 꺼져 있습니다.", "1로 두세요."),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "0", LOW, "브로드캐스트 핑에 응답해서 증폭 공격에 쓰일 수 있습니다.", "1로 두세요."),
]


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def read_sysctl(text):
    """적힌 값만 모은 사전. 같은 이름이 여러 번 나오면 마지막 것이 이긴다(sysctl과 같다)."""
    values = {}
    for name, raw in SYSCTL.findall(text[:2_000_000]):
        values[name] = raw.strip().strip("\"'").strip()
    return values


def read_fstab(text):
    """(마운트 위치, 옵션 목록) 쌍. 첫 칸은 장치라서 버리고, 둘째 칸이 마운트 위치다."""
    rows = []
    for _device, mount, _kind, options in FSTAB.findall(text[:2_000_000]):
        rows.append((mount, set(options.split(","))))
    return rows


def is_sysctl(text):
    if not isinstance(text, str) or len(text) > 20_000_000:
        return False
    return any(name.startswith(("kernel.", "fs.", "net.", "vm.")) for name, _ in SYSCTL.findall(text[:2_000_000]))


def is_fstab(text):
    if not isinstance(text, str) or len(text) > 20_000_000:
        return False
    return bool(FSTAB.search(text[:2_000_000]))


def look_sysctl(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("`/etc/sysctl.conf`, `/etc/sysctl.d/` 아래의 파일, 또는 `/etc/fstab`을 올리거나 내용을 붙여 넣으세요.")
    if not is_sysctl(text) and not is_fstab(text):
        raise ValueError("sysctl 설정이나 fstab이 아닌 것 같습니다. `kernel.yama.ptrace_scope = 1`처럼 적힌 줄이나 `/dev/sda1 / ext4 defaults 0 1`처럼 적힌 줄이 있어야 합니다.")
    out = Looked()

    def add(severity, title, proof, why, fix):
        proof = list(proof)
        out.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))

    values = read_sysctl(text)
    for name, want, severity, why, fix in WEAK:
        if values.get(name) == want:
            add(severity, f"{name} = {want}", [f"{name} = {want}"], why, fix)
    for mount, options in read_fstab(text):
        if mount in TEMP_DIRS:
            missing = [o for o in ("noexec", "nosuid") if o not in options]
            if missing:
                add(MIDDLE, f"{mount}에 실행 막기 옵션이 빠짐", [f"{mount} ... {','.join(sorted(options))}"],
                    "임시 폴더에 올린 파일을 실행하거나 권한을 얻는 데 쓰일 수 있습니다. 빠진 옵션: " + ", ".join(missing) + ".",
                    "fstab의 옵션에 noexec,nosuid를 넣고 다시 마운트하세요.")
    if values and "net.ipv4.ip_forward" in values and values["net.ipv4.ip_forward"] == "1":
        out.notes.append("net.ipv4.ip_forward = 1은 라우터나 게이트웨이라면 맞는 설정입니다. 그렇지 않다면 끄세요.")
    return out


SAMPLES = {
    "weak": ("약해진 커널 설정", "kernel.randomize_va_space = 0\n"
             "kernel.yama.ptrace_scope = 0\n"
             "fs.protected_symlinks = 0\n"
             "net.ipv4.conf.all.accept_redirects = 1\n"
             "/dev/sda2 /tmp ext4 defaults 0 2\n"),
    "good": ("권장 설정", "kernel.randomize_va_space = 2\n"
             "kernel.yama.ptrace_scope = 1\n"
             "fs.protected_symlinks = 1\n"
             "net.ipv4.conf.all.accept_redirects = 0\n"
             "/dev/sda2 /tmp ext4 defaults,noexec,nosuid 0 2\n"),
}


def register(app):
    @app.route("/tools/sysctl", methods=["GET", "POST"])
    def sysctl_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_sysctl(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("sysctl_tool.html", looked=looked, error=error, samples=SAMPLES)
