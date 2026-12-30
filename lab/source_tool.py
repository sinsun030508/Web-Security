"""설치 저장소 설정 살펴보기: 리눅스가 프로그램을 받아 오는 곳에서 서명을 확인하는지, 누구의 열쇠를 어디까지 믿는지 본다.

apt가 서명 없는 저장소를 받아들이는 조건은 진짜 apt 2.8로 서명 없는 저장소를 만들어 스무 가지로 확인했다. 적힌 주소에 접속하지 않는다.
"""

import datetime
import re
from collections import defaultdict
from dataclasses import dataclass, field

from flask import render_template, request

from lab.cookie_rules import split_url
from lab.pcap_base import SEVERITY_ORDER
from lab.pdf_tool import safe
from lab.sent import sent_text
from lab.source_read import read_sources, switch
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
CHECKED = "2026-12-27"  # 끝나는 날을 확인한 날
# 데비안은 LTS, 우분투는 돈을 내지 않는 지원이 끝나는 날. 우분투가 나눠 주는 distro-info-data 2026.10.12에서 뽑았다.
ENDS = {}
for _word in """
    lucid:Ubuntu_10.04:2013-05-09 oneiric:Ubuntu_11.10:2013-05-09 precise:Ubuntu_12.04:2017-04-28 quantal:Ubuntu_12.10:2014-05-16 raring:Ubuntu_13.04:2014-01-27 saucy:Ubuntu_13.10:2014-07-17 trusty:Ubuntu_14.04:2019-04-25
    utopic:Ubuntu_14.10:2015-07-23 vivid:Ubuntu_15.04:2016-02-04 wily:Ubuntu_15.10:2016-07-28 xenial:Ubuntu_16.04:2021-04-30 yakkety:Ubuntu_16.10:2017-07-20 zesty:Ubuntu_17.04:2018-01-13 artful:Ubuntu_17.10:2018-07-19
    bionic:Ubuntu_18.04:2023-05-31 cosmic:Ubuntu_18.10:2019-07-18 disco:Ubuntu_19.04:2020-01-23 eoan:Ubuntu_19.10:2020-07-17 focal:Ubuntu_20.04:2025-05-29 groovy:Ubuntu_20.10:2021-07-22 hirsute:Ubuntu_21.04:2022-01-20
    impish:Ubuntu_21.10:2022-07-14 jammy:Ubuntu_22.04:2027-06-01 kinetic:Ubuntu_22.10:2023-07-20 lunar:Ubuntu_23.04:2024-01-25 mantic:Ubuntu_23.10:2024-07-11 noble:Ubuntu_24.04:2029-05-31 oracular:Ubuntu_24.10:2025-07-10
    plucky:Ubuntu_25.04:2026-01-15 questing:Ubuntu_25.10:2026-07-09 resolute:Ubuntu_26.04:2031-05-29 stonking:Ubuntu_26.10:2027-07-15 tenacious:Ubuntu_27.04:2028-01-20 squeeze:Debian_6.0:2016-02-29 wheezy:Debian_7:2018-05-31
    jessie:Debian_8:2020-06-30 stretch:Debian_9:2022-06-30 buster:Debian_10:2024-06-30 bullseye:Debian_11:2026-08-31 bookworm:Debian_12:2028-06-30 trixie:Debian_13:2030-06-30
""".split():
    _name, _title, _day = _word.split(":")
    ENDS[_name] = (_title.replace("_", " "), _day)
ALPINE = {"3.12": "2022-05-01", "3.13": "2022-11-01", "3.14": "2023-05-01", "3.15": "2023-11-01", "3.16": "2024-05-23", "3.17": "2024-11-22", "3.18": "2025-05-09", "3.19": "2025-11-01", "3.20": "2026-04-01", "3.21": "2026-11-01",
          "3.22": "2027-05-01", "3.23": "2027-11-01", "3.24": "2028-06-01", "3.25": "2028-11-01"}
MIRROR = re.compile(r"/(?:[\w.-]{1,40}/){0,3}(?:ubuntu|debian)(?:-security|-ports|-archive|-debug)?/?\Z", re.I)
OWN = re.compile(r"(?:\A|\.)(?:debian\.org|ubuntu\.com|canonical\.com|alpinelinux\.org|fedoraproject\.org|centos\.org|rockylinux\.org|almalinux\.org|redhat\.com|archlinux\.org|opensuse\.org)\Z")
OLD_LINUX = re.compile(r"vault\.centos\.org|/centos/(?:[5-8]|\$releasever)(?:[./]|\Z)|/archive/fedora/|archive\.debian\.org|old-releases\.ubuntu\.com", re.I)
USER = re.compile(r"(?<=://)[^/@\s]{1,200}@")


@dataclass
class Looked:
    findings: list
    rows: list  # (어디, 주소, 서명 확인, 믿는 열쇠)
    notes: list = field(default_factory=list)


def url_shown(url):
    return safe(USER.sub("●●●@", url), 160)


def host_of(url):
    return split_url(url)[1]


def is_local(url):
    return url.startswith(("file:", "copy:", "cdrom:", "/")) or bool(re.match(r"[a-z+]{3,12}://(?:localhost|127\.|\[::1\])", url))


def is_plain(url):
    return url.lower().startswith(("http://", "ftp://", "mirror+http://", "mirror://"))


def is_distro(repo):
    """배포판의 저장소(또는 그 거울). 열쇠가 처음부터 들어 있다."""
    return bool(repo.urls) and all(OWN.search(host_of(u)) and "ppa." not in u or MIRROR.search(split_url(u)[2]) and "main" in repo.parts for u in repo.urls)


def codename(repo):
    return re.split(r"[-/]", repo.suite)[0].lower()


# ---- 서명을 확인하는지: (판정, 까닭) ----


def apt_check(repo, conf):
    """막음, 물음(경고하고 물어봄), 그냥(말없이 받음). 서명이 없는 저장소를 만났을 때의 일"""
    if switch(repo.options.get("trusted")):
        return "그냥"
    allowed = switch(repo.options.get("allow-insecure"))
    if allowed is None:
        allowed = switch(conf.get("acquire::allowinsecurerepositories"))
    if not allowed:
        return "막음"
    return "그냥" if switch(conf.get("apt::get::allowunauthenticated")) else "물음"


def dnf_switch(value, default):
    word = (value or "").strip().lower()
    return True if word in ("1", "yes", "true", "on") else False if word in ("0", "no", "false", "off") else default


def dnf_checks(repo, main):
    """(꾸러미의 서명, 목록의 서명, 서버의 인증서)를 확인하는지. 적지 않은 값은 [main]을, 거기에도 없으면 dnf의 기본값을 따른다."""
    base = {"gpgcheck": False, "repo_gpgcheck": False, "sslverify": True}
    return tuple(dnf_switch(repo.options.get(key), dnf_switch(main.get(key), start)) for key, start in base.items())


def sig_level(repo, main):
    """pacman의 SigLevel을 [Package, Database]마다 (확인하는 정도, 아무 열쇠나 믿는지)로"""
    now = {"Package": ["Optional", False], "Database": ["Optional", False]}
    for text in (main.get("siglevel", ""), repo.options.get("siglevel", "")):
        for word in text.split():
            both = [k for k in now if word.startswith(k)] or list(now)
            what = re.sub(r"\A(?:Package|Database)", "", word)
            for key in both:
                if what in ("Never", "Optional", "Required"):
                    now[key][0] = what
                elif what in ("TrustedOnly", "TrustAll"):
                    now[key][1] = what == "TrustAll"
    return now


class Look:
    def __init__(self, text):
        self.got = read_sources(text)
        self.out = Looked([], [], list(self.got.notes))
        self.found = defaultdict(list)
        self.said = {}
        for repo in self.got.repos:
            check = {"apt": self.look_apt, "dnf": self.look_dnf, "pacman": self.look_pacman, "apk": self.look_apk}[repo.kind](repo)
            self.look_common(repo)
            self.out.rows.append((f"{safe(repo.file, 80) + ' ' if repo.file else ''}{repo.line}행", " ".join(url_shown(u) for u in repo.urls[:3]) or safe(repo.name, 60), *check))
        if self.got.conf:
            self.look_conf(self.got.conf)
        self.look_whole()
        for (severity, title), proof in self.found.items():
            shown = list(dict.fromkeys(proof))
            self.out.findings.append(Finding(severity, title, shown[:8] + ([f"이런 곳이 {len(shown) - 8}개 더 있음"] if len(shown) > 8 else []), *self.said[severity, title]))
        self.out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))

    def add(self, severity, title, proof, why, fix):
        self.found[severity, title].append(proof)
        self.said[severity, title] = (why, fix)

    def where(self, repo):
        spot = f"{safe(repo.file, 80)}:{repo.line} " if repo.file else f"{repo.line}행 "
        return spot + (f"[{safe(repo.name, 60)}] " if repo.name else "") + (url_shown(repo.urls[0]) if repo.urls else "") + (f" {safe(repo.suite, 60)}" if repo.suite else "")

    # ---- apt ----

    def look_apt(self, repo):
        state, plain, spot = apt_check(repo, self.got.conf), any(map(is_plain, repo.urls)), self.where(repo)
        key = repo.options.get("signed-by", "")
        if all(map(is_local, repo.urls)):
            return "이 컴퓨터의 폴더", "-"
        if state == "그냥":
            self.add(HIGH if plain else MIDDLE, "서명을 확인하지 않고 설치하는 저장소", spot, "서명이 없거나 틀려도 묻지 않고 설치합니다. 설치 프로그램은 관리자 권한으로 돌므로, 내용을 바꾼 사람이 서버를 통째로 갖습니다. " + ("주소가 `http://`라서 같은 네트워크의 사람이 가운데서 바꿀 수 있습니다." if plain else "주소가 HTTPS라 가운데서 바꾸기는 어렵지만, 저장소의 서버가 뚫리면 막을 것이 없습니다."),
                     "`trusted=yes`를 지우고, 저장소의 열쇠를 `/etc/apt/keyrings/`에 받아 `signed-by=`로 적습니다. 내 저장소라면 서명해서 나눠 줍니다.")
            return "하지 않음", "-"
        if state == "물음":
            self.add(MIDDLE, "서명 없는 저장소의 목록을 받음", spot, "서명이 없어도 목록을 받고, 설치할 때 경고하고 물어봅니다. `--allow-unauthenticated`를 붙인 스크립트라면 묻지도 않습니다.", "`allow-insecure=yes`나 `AllowInsecureRepositories`를 지웁니다. 열쇠가 바뀌어 생긴 오류라면 새 열쇠를 받는 것이 맞습니다.")
        if switch(repo.options.get("check-valid-until")) is False:
            self.add(LOW, "낡은 목록도 받아들임", spot, "목록에 적힌 기한을 보지 않습니다. 가운데에 낀 사람이 서명된 옛 목록을 계속 보여 주면, 보안 업데이트가 나온 것을 모르게 됩니다.", "`check-valid-until=no`를 지웁니다. 옛 배포판의 보관소에서만 필요한 설정입니다.")
        if switch(repo.options.get("allow-weak")):
            self.add(LOW, "약한 방식의 서명도 받아들임", spot, "이제는 믿지 않는 옛 해시로 적은 목록도 받습니다.", "저장소가 새 방식으로 서명하게 하고 `allow-weak=yes`를 지웁니다.")
        if is_distro(repo):
            return "함" if state == "막음" else "물어봄", "배포판의 열쇠" if not key else self.key_name(key)
        if not key:
            self.add(MIDDLE, "바깥 저장소의 열쇠를 어디에나 믿음", spot, "`signed-by`가 없는 저장소는 `trusted.gpg.d`에 든 **모든 열쇠** 가운데 아무것으로나 서명하면 됩니다. 거꾸로, 이 저장소의 열쇠를 거기에 넣었다면 그 회사가 배포판의 꾸러미까지 서명할 수 있습니다. 열쇠 하나가 새면 모든 저장소가 뚫립니다.",
                     "열쇠를 `/etc/apt/keyrings/이름.asc`로 옮기고 `[signed-by=/etc/apt/keyrings/이름.asc]`를 적습니다. `apt-key add`로 넣은 것은 `/etc/apt/trusted.gpg`에서도 지웁니다.")
        if "ppa.launchpad" in repo.urls[0]:
            self.add(LOW, "한 사람이 올리는 저장소(PPA)", spot, "개인이나 작은 모임이 올린 꾸러미입니다. 서명은 올린 사람을 확인할 뿐이고, 배포판이 내용을 살펴본 것은 아닙니다.", "아직 쓰는지 보고, 쓰지 않으면 지웁니다. 필요한 꾸러미만 받게 우선순위(`preferences.d`)를 정할 수도 있습니다.")
        return "함" if state == "막음" else "물어봄", self.key_name(key) if key else "아무 열쇠나"

    def key_name(self, key):
        return "설정에 적힌 열쇠" if "BEGIN PGP" in key else safe(key, 80)

    def look_conf(self, conf):
        for name, value in conf.items():
            shown = f"{safe(name, 120)} \"{safe(USER.sub('●●●@', value), 80)}\""
            tail = name.rpartition("::")[2]
            if name.startswith("acquire::") and tail in ("verify-peer", "verify-host") and switch(value) is False:
                self.add(MIDDLE, "저장소 서버의 인증서를 확인하지 않음", shown, "HTTPS인데 서버가 진짜인지 보지 않습니다. 서명이 남아 있으면 꾸러미를 바꾸지는 못하지만, 무엇을 설치하는지 보이고 저장소의 아이디와 비밀번호가 새어 나갑니다. `trusted=yes`와 함께 있으면 아무것도 막지 못합니다.", "이 줄을 지웁니다. 회사의 인증서를 쓰는 서버라면 `Acquire::https::CAInfo`에 그 인증서를 적습니다.")
            elif name in ("acquire::allowinsecurerepositories", "acquire::allowdowngradetoinsecurerepositories") and switch(value) or name == "apt::get::allowunauthenticated" and switch(value):
                both = switch(conf.get("acquire::allowinsecurerepositories")) and switch(conf.get("apt::get::allowunauthenticated"))
                self.add(HIGH if both else MIDDLE, "모든 저장소에서 서명 확인을 느슨하게 함", shown, "한 저장소가 아니라 이 컴퓨터의 모든 저장소에 걸립니다. " + ("두 설정이 함께 있어서, 서명이 없는 꾸러미도 묻지 않고 설치합니다." if both else "서명이 없는 저장소를 만나도 멈추지 않게 하는 설정입니다."), "이 줄을 지웁니다. 오류가 나는 저장소만 골라 열쇠를 고칩니다.")
            elif name == "acquire::check-valid-until" and switch(value) is False:
                self.add(LOW, "낡은 목록도 받아들임", shown, "모든 저장소에서 목록의 기한을 보지 않습니다. 보안 업데이트가 나온 것을 숨기는 공격을 알아채지 못합니다.", "이 줄을 지웁니다.")
            elif name == "apt::periodic::unattended-upgrade" and value.strip() == "0":
                self.add(LOW, "보안 업데이트를 저절로 설치하지 않음", shown, "사람이 직접 하지 않으면 구멍이 막히지 않은 채로 남습니다.", "다른 방법으로 업데이트하고 있지 않다면 `\"1\"`로 바꿉니다.")
            if USER.search(value):
                self.secret(shown)

    def secret(self, spot):
        self.add(MIDDLE, "주소에 적힌 아이디와 비밀번호", spot, "이 파일은 보통 누구나 읽을 수 있습니다. 서버의 다른 사용자와 문제를 묻느라 붙여 넣은 글을 본 사람이 저장소에 들어갈 수 있습니다.", "apt는 `/etc/apt/auth.conf.d/`에 옮겨 적고 관리자만 읽게(`600`) 합니다. dnf는 `.repo` 파일의 권한을 줄입니다. 이미 퍼진 비밀번호는 바꿉니다.")

    # ---- dnf, pacman, apk ----

    def look_dnf(self, repo):
        package, index, peer = dnf_checks(repo, self.got.main)
        spot, plain = self.where(repo), any(map(is_plain, repo.urls))
        keys = [k for k in re.split(r"[\s,]+", repo.options.get("gpgkey", "")) if k]
        if repo.urls and all(map(is_local, repo.urls)):
            return "이 컴퓨터의 폴더", "-"
        told = "gpgcheck" in repo.options or "gpgcheck" in self.got.main
        if not package and not told:
            self.out.notes.append(f"{spot.strip()}에는 `gpgcheck`가 없습니다. `/etc/dnf/dnf.conf`의 `[main]`에 있는 값을 따르고, 거기에도 없으면 dnf는 서명을 확인하지 않습니다.")
        elif not package and index:
            self.add(LOW, "꾸러미의 서명은 보지 않고 목록의 서명만 봄", spot, "목록의 서명이 맞으면 목록에 적힌 해시로 꾸러미를 확인하므로 가운데서 바꾸지는 못합니다. 꾸러미를 만든 사람의 서명은 보지 않습니다.", "꾸러미에도 서명이 있으면 `gpgcheck=1`로 바꿉니다.")
        elif not package:
            self.add(HIGH if plain or not peer else MIDDLE, "서명을 확인하지 않고 설치하는 저장소", spot, "`gpgcheck=0`이라 누가 만든 꾸러미든 설치합니다. 설치 프로그램은 관리자 권한으로 돕니다. " + ("주소가 `http://`이거나 인증서를 보지 않아서, 가운데에 낀 사람이 꾸러미를 바꿀 수 있습니다." if plain or not peer else "주소가 HTTPS라 가운데서 바꾸기는 어렵지만, 저장소의 서버가 뚫리면 막을 것이 없습니다."),
                     "`gpgcheck=1`로 바꾸고 `gpgkey=`에 저장소의 열쇠를 적습니다.")
        if not peer:
            self.add(MIDDLE, "저장소 서버의 인증서를 확인하지 않음", spot, "`sslverify=0`이라 서버가 진짜인지 보지 않습니다. 저장소에 아이디로 들어간다면 그 비밀번호도 새어 나갑니다.", "이 줄을 지웁니다. 회사의 인증서를 쓰면 `sslcacert=`에 적습니다.")
        for key in keys:
            if is_plain(key):
                self.add(MIDDLE, "열쇠를 HTTP로 받음", f"{spot} gpgkey={url_shown(key)}", "처음 설치할 때 가운데에 낀 사람이 자기 열쇠를 줄 수 있습니다. 그다음부터는 그 사람이 서명한 꾸러미가 진짜로 보입니다.", "`https://` 주소로 바꾸고, 받은 열쇠의 지문을 저장소의 안내와 견줍니다.")
        if repo.options.get("password"):
            self.secret(f"{spot} password=●●●")
        return "함" if package else "목록만" if index else "하지 않음" if told else "[main]을 따름", ", ".join(url_shown(k) for k in keys[:2]) or "-"

    def look_pacman(self, repo):
        level = sig_level(repo, self.got.main)
        spot, (how, anyone) = self.where(repo), level["Package"]
        plain = any(map(is_plain, repo.urls))
        if repo.urls and all(map(is_local, repo.urls)):
            return "이 컴퓨터의 폴더", "-"
        if how != "Required":
            self.add(HIGH if plain else MIDDLE, "서명을 확인하지 않고 설치하는 저장소", spot, ("서명을 아예 보지 않습니다(`Never`)." if how == "Never" else "서명이 있으면 확인하지만, **없으면 그냥 설치**합니다(`Optional`). 가운데서 바꾸는 사람은 서명을 빼고 보내면 됩니다.") + " 설치 프로그램은 관리자 권한으로 돕니다.", "`SigLevel = Required DatabaseOptional`로 바꾸고, 저장소의 열쇠를 `pacman-key`로 넣고 확인합니다.")
        elif anyone:
            self.add(MIDDLE, "확인하지 않은 열쇠로 한 서명도 믿음", spot, "`TrustAll`은 열쇠고리에 있기만 하면 믿는다고 표시하지 않은 열쇠도 받아들입니다.", "`TrustedOnly`로 두고 저장소의 열쇠만 `pacman-key --lsign-key`로 믿습니다.")
        return {"Required": "함", "Optional": "있을 때만", "Never": "하지 않음"}[how], "아무 열쇠나" if anyone else "믿는 열쇠만" if how != "Never" else "-"

    def look_apk(self, repo):
        return ("이 컴퓨터의 폴더", "-") if is_local(repo.urls[0]) else ("함", "/etc/apk/keys")

    # ---- 모두 ----

    def look_common(self, repo):
        spot = self.where(repo)
        if any(USER.search(u) for u in repo.urls):
            self.secret(spot)
        if any(is_plain(u) for u in repo.urls) and not is_distro(repo) and repo.kind != "pacman":
            self.add(LOW, "HTTP로 받는 바깥 저장소", spot, "서명을 확인한다면 내용을 바꾸지는 못합니다. 그래도 어떤 프로그램의 어느 판을 쓰는지 길목에서 보이고, 업데이트를 막거나 늦출 수 있습니다.", "저장소가 HTTPS를 쓰면 주소를 `https://`로 바꿉니다.")
        for url in repo.urls:
            if OLD_LINUX.search(url):
                self.add(HIGH, "지원이 끝난 배포판의 보관소", spot, "더는 고치지 않는 판을 모아 둔 곳입니다. 업데이트를 해도 새로 알려진 구멍은 막히지 않습니다.", "지원하는 판으로 옮깁니다. 바로 옮기지 못하면 바깥에서 닿지 않게 하고, 돈을 내는 연장 지원을 알아봅니다.")
                break

    def look_whole(self):
        today = max(datetime.date.today().isoformat(), CHECKED)
        distro = [r for r in self.got.repos if r.kind == "apt" and not r.source and is_distro(r)]
        names = {codename(r) for r in distro if codename(r) in ENDS}
        for repo in distro:
            title, day = ENDS.get(codename(repo), ("", ""))
            if day and day < today:
                self.add(HIGH, "지원이 끝난 배포판", f"{title} ({codename(repo)}): {day}에 끝남", "보안 업데이트가 더 나오지 않습니다. 우분투의 LTS는 무료 지원이 끝난 뒤에도 Ubuntu Pro로 이어서 받을 수 있는데, 그 저장소가 여기에 보이지 않을 수 있습니다.", "지원하는 판으로 올립니다. 우분투라면 `pro status`로 연장 지원을 받고 있는지 먼저 봅니다.")
        if distro and names and not any("-security" in r.suite or "/updates" in r.suite or "security" in host_of(r.urls[0]) for r in distro) and not any(ENDS[n][1] < today for n in names):
            self.add(MIDDLE, "보안 업데이트를 받는 곳이 없음", ", ".join(sorted(names)), "배포판의 저장소는 있는데 `-security`가 붙은 줄이 넣은 글에 없습니다. 이대로라면 보안 업데이트가 늦게 오거나 오지 않습니다. 다른 파일에 적혀 있을 수도 있습니다.", "`/etc/apt/sources.list.d/`까지 모두 봅니다. 정말 없으면 `" + sorted(names)[0] + "-security`를 더합니다.")
        if len(names) > 1:
            self.add(LOW, "서로 다른 판의 저장소가 섞임", ", ".join(sorted(names)), "두 판의 꾸러미가 섞이면 업데이트가 멈추거나, 어느 쪽의 보안 업데이트도 제대로 받지 못합니다.", "쓰는 판 하나만 남깁니다.")
        lines = {r.suite.lstrip("v") for r in self.got.repos if r.kind == "apk" and not is_local(r.urls[0]) and not r.options["tag"]}
        for line in sorted(lines):
            if ALPINE.get(line, "9") < today or re.fullmatch(r"[12]\.\d{1,2}|3\.(?:\d|1[01])", line):
                self.add(HIGH, "지원이 끝난 배포판", f"Alpine {line}" + (f": {ALPINE[line]}에 끝남" if line in ALPINE else ""), "보안 업데이트가 더 나오지 않습니다.", "새 판으로 올립니다. 도커 이미지라면 `FROM`의 태그를 바꿔 다시 만듭니다.")
        if "edge" in lines and len(lines) > 1:
            self.add(MIDDLE, "시험하는 판(edge)이 섞임", ", ".join(sorted(lines)), "`edge`의 꾸러미가 새 판이라 정식 판의 것을 밀어냅니다. 업데이트할 때 뜻하지 않게 바뀌고, 보안 확인을 덜 거친 꾸러미가 들어옵니다.", "`@edge http…`처럼 이름표를 붙이고, 필요한 꾸러미만 `apk add 이름@edge`로 받습니다.")


def look_sources(text) -> Looked:
    return Look(text).out


BAD = """\
==> /etc/apt/sources.list <==
deb http://archive.ubuntu.com/ubuntu noble main universe
deb http://archive.ubuntu.com/ubuntu noble-updates main universe

==> /etc/apt/sources.list.d/camera.list <==
deb [trusted=yes] http://apt.camera-tools.example/ubuntu stable main

==> /etc/apt/sources.list.d/editor.list <==
deb [arch=amd64] https://packages.editor.example/apt stable main

==> /etc/apt/apt.conf.d/99fix <==
Acquire::https::Verify-Peer "false";
"""
GOOD = """\
==> /etc/apt/sources.list.d/ubuntu.sources <==
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

==> /etc/apt/sources.list.d/editor.list <==
deb [arch=amd64 signed-by=/etc/apt/keyrings/editor.asc] https://packages.editor.example/apt stable main
"""


def register(app):
    @app.route("/tools/sources", methods=["GET", "POST"])
    def source_tool():
        looked, error, text = None, None, ""
        if request.method == "POST":
            sample = request.form.get("sample", "")
            text = {"bad": BAD, "good": GOOD}.get(sample) or sent_text()
            try:
                looked = look_sources(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("source_tool.html", looked=looked, error=error, text=text if request.form.get("sample") else "")
