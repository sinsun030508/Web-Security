"""루비 라이브러리 목록 검사: Gemfile과 Gemfile.lock. 루비로 실행하지 않고 줄마다 글자로만 읽는다.

취약점은 실습과 이어지는 것만 담았고, 버전은 2026-12-26에 OSV가 모은 GitHub 권고에서 확인했다.
"""

import re

from lab.code_deps_java import number

STORAGE = "사진을 ImageMagick으로 처리하는 Active Storage에서, 조작한 파일을 올리면 서버의 파일을 읽거나 쓸 수 있습니다."
KNOWN = {
    **{name: [(low, fixed, "높음", STORAGE, "CVE-2026-122006", "upload") for low, fixed in (("0", "8.0.5.2"), ("8.1.0", "8.1.4.1"))] for name in ("rails", "activestorage")},
    "rack": [(low, fixed, "높음", "`Rack::Static`으로 연 폴더의 이름과 앞이 같은 다른 파일까지 보내 줍니다.", "CVE-2026-34785", "traversal")
             for low, fixed in (("0", "2.2.23"), ("3.0.0", "3.1.21"), ("3.2.0", "3.2.6"))],
    "rack-session": [("2.0.0", "2.1.2", "높음", "비밀 키를 몰라도 세션 쿠키를 위조할 수 있습니다.", "CVE-2026-39324", "deserialize")],
    "nokogiri": [("0", "1.18.9", "높음", "함께 들어 있는 libxml2가 조작한 XML을 읽다가 메모리를 깨뜨릴 수 있습니다.", "GHSA-353f-x4gh-cqq8", "xxe")],
    "devise": [("0", "5.0.4", "중간", "`Timeoutable`을 쓰면 로그인이 풀린 사용자를 공격자의 사이트로 보낼 수 있습니다.", "CVE-2026-40295", "redirect")],
    "puma": [(low, fixed, "높음", "앞의 프록시와 요청의 끝을 다르게 읽어 요청을 몰래 끼워 넣을 수 있습니다.", "CVE-2023-40175", "smuggle") for low, fixed in (("0", "5.6.7"), ("6.0.0", "6.3.1"))],
    "sinatra": [("0", "2.2.0", "높음", "정적 파일을 보낼 때 공개 폴더 밖의 파일인지 확인하지 않습니다.", "CVE-2022-29970", "traversal"),
                ("2.2.0", "4.1.0", "중간", "`X-Forwarded-Host` 머리글로 이동할 주소를 바꿀 수 있습니다.", "CVE-2024-21510", "hostreset")],
    "jwt": [(low, fixed, "높음", "키를 찾지 못해 빈 글을 넘기면, 빈 키로 위조한 토큰을 받아들입니다.", "CVE-2026-45363", "jwt") for low, fixed in (("0", "2.10.3"), ("3.0.0", "3.2.0"))],
    "omniauth": [("0", "2.0.0", "높음", "다른 사이트가 사용자의 계정에 공격자의 소셜 계정을 몰래 이을 수 있습니다.", "CVE-2015-9284", "csrf")],
    "ruby-saml": [("0", "1.18.0", "높음", "서명한 XML을 끼워 맞춰 다른 사람으로 로그인할 수 있습니다.", "CVE-2025-66567", "jwt")],
    "rubyzip": [("0", "3.4.0", "높음", "조작한 ZIP을 풀면 이름의 앞이 같은 옆 폴더에 파일을 쓸 수 있습니다.", "CVE-2026-85396", "zipslip")],
    "sidekiq": [("7.2.0", "7.2.4", "중간", "관리 화면의 링크를 누르면 스크립트가 실행됩니다.", "CVE-2024-32887", "xss")],
    "carrierwave": [(low, fixed, "높음", "`manipulate!`의 옵션에 입력값을 넘기면 코드로 실행됩니다.", "CVE-2021-21305", "ssti") for low, fixed in (("0", "1.3.2"), ("2.0.0", "2.1.1"))],
}
STOLEN = {"rest-client": {"1.6.10", "1.6.11", "1.6.12", "1.6.13"}, "strong_password": {"0.0.7"}, "bootstrap-sass": {"3.2.0.3"}}
POPULAR = """rails rack puma nokogiri devise sidekiq rspec rspec-rails rubocop sinatra bundler bootsnap redis faraday httparty capybara factory_bot factory_bot_rails activerecord mysql2 sqlite3
    kaminari omniauth jekyll rest-client carrierwave pundit cancancan bcrypt activeadmin turbo-rails importmap-rails stimulus-rails jbuilder sprockets-rails selenium-webdriver webmock""".split()
WORD = r"""["']([^"'\n]{1,300})["']"""
GEM = re.compile(rf"\s*gem[ (]\s*{WORD}(.*)")
SOURCE = re.compile(rf"\s*source[ (]\s*(?:{WORD}|:(\w+))(.*)")
OPTION = re.compile(rf"""(?:\b(\w+):|:(\w+)\s*=>)\s*{WORD}""")
RULE = re.compile(r"(~>|>=|<=|!=|=|<|>)?\s*(\d[\w.]{0,60})")
LOCKED = re.compile(r" {4}([A-Za-z0-9][\w.-]{0,100}) \((\d[\w.]{0,60})(?:-[\w.-]{1,60})?\)")


def is_lock(text) -> bool:
    return bool(re.search(r"^(?:GEM|GIT|PATH)\n  remote: ", text[:20_000], re.M))


def is_gemfile(text) -> bool:
    return bool(re.search(rf"^source[ (]\s*(?:{WORD}|:rubygems)", text, re.M) or re.search(rf"^[ \t]*gem[ (]\s*{WORD}", text, re.M) and not re.search(r"^[ \t]*(?:class|def|module)\s", text, re.M))


def ceiling(sign, version):
    """이 버전부터는 설치되지 않음. 정확히 고정했으면 None."""
    if sign in (None, "=", "<="):
        return None
    parts = [int(p) for p in re.findall(r"\d{1,9}", version)][:6]
    if sign == "~>":
        keep = parts[:-1] or parts[:1]
        return number(".".join(map(str, (*keep[:-1], keep[-1] + 1))))
    return number(version) if sign == "<" else (10**9, 0, 0)


def check_gemfile(text, deps, out):
    sources = []
    for line, row in enumerate(text.split("\n"), 1):
        row = re.sub(r"(?:^|\s)#.*", "", row[:2000]).rstrip()
        if m := SOURCE.match(row):
            url, block = m[1] or ("http://rubygems.org" if m[2] in ("rubygems", "gemcutter", "rubyforge") else ""), re.search(r"\bdo\b", m[3])
            if url.startswith("http://"):
                deps.link(url, line)
            if not block:
                sources.append((url, line))
            continue
        m = GEM.match(row)
        if not m:
            continue
        name, rest = m[1], m[2]
        options = {a or b: value for a, b, value in OPTION.findall(rest)}
        deps.name(name, line)
        if address := options.get("source"):
            if address.startswith("http://"):
                deps.link(address, line)
        place = options.get("git") or options.get("github") and f"github:{options['github']}" or options.get("gist") and f"git+{options['gist']}"
        if place:
            fixed = re.fullmatch(r"[0-9a-f]{40}", options.get("ref", ""))
            deps.link(place + ("#" + options["ref"] if fixed else "" if place.startswith(("github:", "git:")) or ".git" in place else ".git"), line)
            continue
        if "path" in options:
            continue
        rules = [r for value in re.findall(WORD, OPTION.sub("", rest)) if (r := RULE.fullmatch(value.strip()))]
        lows = [number(r[2]) for r in rules if r[1] not in ("<", "!=", ">")]
        tops = [ceiling(r[1], r[2]) for r in rules if r[1] not in ("!=", ">=", ">")]
        if not rules or not tops:
            deps.loose.append((name, line))
        elif lows:
            exact = None in tops
            deps.version(name, ", ".join(r[0] for r in rules).removeprefix("= "), line, max(lows), None if exact else min(tops))
    if len(sources) > 1:
        out.add("중간", "두 저장소에서 함께 찾음", sources[1][1], "어느 저장소의 gem인지 정해 두지 않으면, 사내 gem과 같은 이름을 공개 저장소에 올린 악성 패키지가 대신 설치될 수 있습니다.",
                "사내 저장소의 gem은 그 저장소의 묶음 안에 적습니다.", f'source "{sources[1][0] or "https://gems.company.example"}" do\n  gem "사내-gem"\nend', "")


def check_lock(text, deps):
    seen = set()
    for line, row in enumerate(text.split("\n"), 1):
        row = row[:1000]
        if row.startswith("  remote: http://"):
            deps.link(row[10:].strip(), line)
        elif (m := LOCKED.fullmatch(row)) and m[1] not in seen:
            seen.add(m[1])
            deps.version(m[1], m[2], line, number(m[2]), None)
