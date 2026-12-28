"""크롬 계열 브라우저의 설정 파일(Preferences)에서, 사이트에 허락해 둔 알림과 카메라, 바뀐 시작 화면, 스토어 밖의 확장 프로그램을 찾는다."""

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask import render_template, request

from lab.extension_tool import EVERYWHERE
from lab.extension_tool import STORES as UPDATE_STORES
from lab.mail_check import fake_brand
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding
from lab.url_tool import near_brand, readable

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
KINDS = {"notifications": "알림 보내기", "media_stream_camera": "카메라", "media_stream_mic": "마이크", "geolocation": "위치", "geolocation_with_options": "위치", "clipboard": "복사한 글 읽기", "popups": "새 창 띄우기",
         "automatic_downloads": "여러 파일을 묻지 않고 내려받기", "mixed_script": "암호화하지 않은 내용 섞기", "local_network_access": "집 안의 다른 기기에 접속", "local_network": "집 안의 다른 기기에 접속", "loopback_network": "이 컴퓨터의 다른 프로그램에 접속",
         "file_system_write_guard": "파일 고치기", "display_capture": "화면 보기"}
STRONG = ["media_stream_camera", "media_stream_mic", "geolocation", "geolocation_with_options", "clipboard", "local_network_access", "local_network", "loopback_network", "automatic_downloads", "mixed_script", "file_system_write_guard", "display_capture"]
PATTERN = re.compile(r"(?:(\*|https?|file)://)?(\[\*\.\])?(\*|\[[0-9a-fA-F:.]{2,45}\]|[\w.-]{1,253})?(?::(?:\d{1,5}|\*))?(?:/\*)?")
SCARE = re.compile(r"anti-?virus|virus|malware|security-?(?:alert|check|scan|update)|(?:pc|device|system|phone)-?(?:clean|protect|scan|alert|guard)|defender|captcha|robot|not-?a-?bot|human-?(?:check|verif)|(?:click|press|tap)-?(?:allow|ok|here)|allow-?(?:click|noti|push)|push-?(?:noti|news|alert|ads?)|prize|reward|winner|jackpot|casino|adult|xxx", re.I)
ODD_ENDS = {"top", "xyz", "click", "icu", "buzz", "cyou", "sbs", "monster", "quest", "rest", "cfd", "bond", "hair", "autos", "beauty", "skin", "makeup", "boats", "pics", "lol", "zip", "mov"}
SEARCH = ("google.com", "google.co.kr", "bing.com", "naver.com", "daum.net", "duckduckgo.com", "yahoo.com", "ecosia.org", "startpage.com", "brave.com", "msn.com", "nate.com", "zum.com", "perplexity.ai")
KST = timezone(timedelta(hours=9))
MAX_LISTED, MAX_ROWS = 15, 80
CHEAP = "값싸게 많이 쓰고 버리는 주소 끝"
STOP = "**설정 → 개인 정보 보호 및 보안 → 사이트 설정**에서 "


@dataclass
class Site:
    scheme: str
    wide: bool  # 아래 이름까지 모두
    host: str  # "*"이면 모든 사이트
    when: str = ""


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    rows: list = field(default_factory=list)  # (사이트, 허락한 것, 마지막으로 바뀐 날)
    extensions: list = field(default_factory=list)  # (이름, 번호, 넣은 곳, 깐 날, 켜짐, 닿는 사이트)
    notes: list = field(default_factory=list)


def part(data, *path):
    """path를 따라 들어간 사전. 모양이 다르면 빈 사전."""
    for key in path:
        data = data.get(key) if isinstance(data, dict) else None
    return data if isinstance(data, dict) else {}


def day(value):
    """1601년부터 센 마이크로초를 한국 날짜로."""
    if not re.fullmatch(r"\d{15,18}", str(value)):
        return ""
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(value))).astimezone(KST).strftime("%Y-%m-%d")


def allowed(rule):
    if not isinstance(rule, dict):
        return False
    setting = rule.get("setting")
    until = str(rule.get("expiration") or "0")
    if until.isdigit() and 0 < int(until) / 1_000_000 - 11_644_473_600 < time.time():
        return False
    return setting == 1 and setting is not True or isinstance(setting, dict) and 1 in (setting.get("precise"), setting.get("approximate"))


def sites(data, kind):
    found = []
    for pattern, rule in part(data, "profile", "content_settings", "exceptions", kind).items():
        m = PATTERN.fullmatch(pattern.partition(",")[0][:400])
        if m and allowed(rule) and (m[3] or m[1]):
            found.append(Site(m[1] or "*", bool(m[2]), m[3] or "*", day(rule.get("last_modified"))))
    return found


def show(site):
    if site.host == "*":
        return "모든 사이트"
    return ("http://" if site.scheme == "http" else "") + ("*." if site.wide else "") + clean(readable(site.host), 100)


def base(host):
    """넓게 묶어 볼 이름. co.kr 같은 두 마디 끝은 세 마디로."""
    labels = host.split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in ("co", "or", "go", "ac", "ne", "re", "pe", "com", "net", "org") else 2
    return ".".join(labels[-keep:])


def odd(host):
    """이름만 보고 이상한 까닭. 없으면 빈 글."""
    if host == "*" or host.startswith("["):
        return ""
    if real := near_brand(host) or fake_brand(host):
        return f"{real}을(를) 흉내 낸 이름"
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        return "" if host.startswith(("127.", "10.", "192.168.")) else "이름 없이 숫자로 된 주소"
    if SCARE.search(host):
        return "경고나 경품처럼 보이는 이름"
    if host.rpartition(".")[2].lower() in ODD_ENDS:
        return CHEAP
    return ""


def worst(hosts):
    """이름의 끝만 낯선 곳은 흔한 사이트일 수도 있어 낮추어 본다."""
    return HIGH if any(odd(h) not in ("", CHEAP) for h in hosts) else MIDDLE


def web_host(url):
    try:
        return (urlsplit(url).hostname or "") if isinstance(url, str) and re.match(r"https?://", url) else ""
    except ValueError:
        return ""


def known(host):
    return any(host == s or host.endswith("." + s) for s in SEARCH)


def look_browser(text):
    if not text.strip():
        raise ValueError("브라우저의 `Preferences` 파일을 올리세요. 찾는 곳은 아래에 적혀 있습니다.")
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        raise ValueError("JSON으로 읽지 못했습니다. `Preferences`나 `Secure Preferences` 파일을 **통째로** 올려 주세요.") from None
    if not isinstance(data, dict) or not (part(data, "profile") or part(data, "extensions") or part(data, "protection") or part(data, "session")):
        raise ValueError("브라우저의 설정 파일이 아닌 것 같습니다. 이름이 `Preferences`인 파일을 올려 주세요. 파이어폭스의 설정은 [파이어폭스 설정 살펴보기](/tools/firefox)에서 봅니다. 사파리는 읽지 못합니다.")
    out = Looked()

    def add(severity, title, proof, why, fix):
        proof = list(proof)
        out.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}곳"] if len(proof) > MAX_LISTED else []), why, fix))

    held = {}
    for kind in KINDS:
        for site in sites(data, kind):
            held.setdefault(kind, []).append(site)
    look_defaults(data, held, add)
    look_notices(held.pop("notifications", []), out, add)
    for kind in STRONG:
        look_kind(kind, held.get(kind, []), add)
    look_start(data, add)
    look_safety(data, add)
    look_extensions(data, out, add)
    together = {}
    for kind in KINDS:
        for site in held.get(kind, []) if kind != "notifications" else sites(data, kind):
            name = show(site)
            words, when = together.setdefault(name, ([], []))
            if KINDS[kind] not in words:
                words.append(KINDS[kind])
            when.append(site.when)
    out.rows = [(name, ", ".join(words), max(when) or "적혀 있지 않음") for name, (words, when) in list(together.items())[:MAX_ROWS]]
    if len(together) > MAX_ROWS:
        out.notes.append(f"표에는 {MAX_ROWS}곳만 보여 줍니다. 모두 {len(together)}곳입니다.")
    if not part(data, "profile"):
        out.notes.append("이 파일에는 **사이트에 허락한 것이 없습니다.** 같은 폴더의 `Preferences`도 올려 보세요.")
    elif not part(data, "extensions", "settings"):
        out.notes.append("확장 프로그램은 이 파일에 없습니다. 윈도우에서는 같은 폴더의 `Secure Preferences`에 적혀 있으니 그것도 올려 보세요.")
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return out


def look_defaults(data, held, add):
    opened = [KINDS[k] for k in ("notifications", *STRONG) if part(data, "profile", "default_content_setting_values").get(k) == 1 or any(s.host == "*" for s in held.get(k, []))]
    if opened:
        add(HIGH, "모든 사이트에 묻지 않고 허락함", [f"기본값이 '허용': {word}" for word in dict.fromkeys(opened)], "처음 가 보는 사이트도 묻지 않고 이 일을 합니다. 보통은 사이트마다 물어보게 되어 있으므로, 누가 바꾸었거나 프로그램이 바꾼 것입니다.", STOP + "그 항목을 열어 '사이트에서 요청할 수 있음'으로 되돌립니다.")


def look_notices(found, out, add):
    found = [s for s in found if s.host != "*"]
    strange = {show(s): f"{show(s)}: {odd(s.host)}" + (f" ({s.when})" if s.when else "") for s in found if odd(s.host)}
    groups = {}
    for s in found:
        if not re.fullmatch(r"[\d.]+", s.host):
            groups.setdefault(base(s.host), set()).add(s.host)
    many = [f"{name}: {', '.join(sorted(hosts)[:4])}" + (" …" if len(hosts) > 4 else "") for name, hosts in groups.items() if len(hosts) > 2]
    if strange:
        add(worst(s.host for s in found), "가짜 경고를 보낼 수 있는 사이트에 알림을 허락함", strange.values(), "**'바이러스가 발견되었습니다' 같은 알림은 브라우저가 아니라 이런 사이트가 보냅니다.** 컴퓨터가 감염된 것이 아니라 '로봇이 아니면 허용을 누르세요'에 속아 허락한 것입니다. 브라우저 창을 닫아도 계속 뜹니다. 이름만 보고 짐작한 것이라 아는 사이트일 수도 있습니다.",
            STOP + "알림을 열어 그 사이트를 지웁니다. **알림 속의 전화번호로 전화하거나 프로그램을 받지 마세요.** 이미 받았다면 파일을 지우고 백신으로 검사합니다.")
    if many:
        add(MIDDLE, "앞부분만 다른 같은 사이트 여럿에 알림을 허락함", many, "알림 광고를 보내는 쪽이 자주 쓰는 방식입니다. 하나를 막아도 다른 이름으로 계속 보냅니다. 큰 서비스가 이름을 나누어 쓰는 것일 수도 있습니다.", STOP + "모르는 이름이면 모두 지웁니다.")
    rest = [show(s) + (f" ({s.when})" if s.when else "") for s in found if show(s) not in strange]
    if rest:
        add(LOW, f"알림을 허락한 사이트 {len(rest)}곳", rest, "대부분은 문제가 없습니다. 다만 사이트가 팔리거나 뚫리면 같은 허락으로 광고와 가짜 경고를 보낼 수 있습니다.", "기억나지 않는 곳은 지웁니다. 필요하면 그 사이트가 다시 묻습니다.")


def look_kind(kind, found, add):
    found = [s for s in found if s.host != "*"]
    word = KINDS[kind]
    plain = [show(s) for s in found if s.scheme == "http" and not s.host.startswith(("127.", "localhost"))]
    if plain and kind in ("media_stream_camera", "media_stream_mic", "geolocation", "geolocation_with_options", "clipboard"):
        add(MIDDLE, f"암호화하지 않은 사이트에 허락함: {word}", plain, "같은 와이파이에 있는 사람이 그 사이트인 척하면 이 허락도 함께 씁니다.", STOP + f"{word}을(를) 열어 지웁니다.")
    if found and kind == "mixed_script":
        add(MIDDLE, "보안 연결에 암호화하지 않은 내용을 섞게 함", [show(s) for s in found], "자물쇠가 보여도 중간에서 스크립트를 바꿔 넣을 수 있습니다. 옛 사이트를 열려고 한 번 허락한 것이 그대로 남습니다.", STOP + "'안전하지 않은 콘텐츠'를 열어 지웁니다.")
    elif found and (names := [f"{show(s)}: {odd(s.host)}" for s in found if odd(s.host)]):
        add(worst(s.host for s in found), f"이상한 이름의 사이트에 허락함: {word}", names, "이름만 보고 짐작한 것입니다. 그 사이트를 열어 두면 다시 묻지 않고 이 일을 합니다.", STOP + "그 사이트를 찾아 지웁니다.")


def look_start(data, add):
    session = part(data, "session")
    urls = session.get("startup_urls") if session.get("restore_on_startup") in (4, 6) else []
    first = [web_host(u) for u in (urls if isinstance(urls, list) else [])] + ([web_host(data.get("homepage"))] if data.get("homepage_is_newtabpage") is False else [])
    first = [h for h in dict.fromkeys(first) if h]
    engine = web_host(part(data, "default_search_provider_data", "template_url_data").get("url"))
    if strange := [f"처음 여는 곳: {h} ({odd(h)})" for h in first if odd(h)] + ([f"검색: {engine} ({odd(engine)})"] if engine and odd(engine) else []):
        add(worst([*first, engine]), "브라우저가 여는 첫 화면이나 검색이 이상한 곳으로 바뀜", strange, "공짜 프로그램을 깔 때 함께 바뀌는 일이 많습니다. 검색어가 모두 그곳을 지나고, 결과에 가짜 다운로드가 섞입니다.", "**설정 → 시작 그룹**과 **설정 → 검색엔진**에서 되돌리고, 최근에 깐 프로그램과 확장 프로그램을 지웁니다. 다시 바뀌면 지우지 못한 프로그램이 남아 있는 것입니다.")
    if other := [f"처음 여는 곳: {h}" for h in first if not odd(h) and not known(h)] + ([f"검색: {engine}"] if engine and not odd(engine) and not known(engine) else []):
        add(LOW, "첫 화면이나 검색을 따로 정해 둠", other, "내가 정했으면 괜찮습니다.", "정한 기억이 없으면 설정에서 되돌리고, 최근에 깐 프로그램을 살펴보세요.")


def look_safety(data, add):
    if part(data, "safebrowsing").get("enabled") is False:
        add(HIGH, "위험한 사이트를 막아 주는 기능이 꺼져 있음", ["safebrowsing.enabled: false"], "가짜 로그인 화면과 악성 파일로 알려진 곳을 열 때 나오는 빨간 경고가 나오지 않습니다.", "**설정 → 개인 정보 보호 및 보안 → 보안 → 세이프 브라우징**에서 '표준 보호'를 고릅니다.")
    proxy = part(data, "proxy")
    if proxy.get("mode") in ("fixed_servers", "pac_script"):
        server = proxy.get("server")
        shown = f"proxy.server: {server}" if isinstance(server, str) and re.fullmatch(r"(?:\w{1,6}=?(?:://)?)?(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}", server) else f"proxy.mode: {proxy['mode']}"
        add(MIDDLE, "브라우저의 모든 접속이 다른 서버를 거침", [shown], "그 서버의 주인은 어디에 접속하는지 모두 압니다. VPN이나 회사의 프로그램이 정하기도 합니다.", "내가 쓰는 프로그램이 아니면, 프록시를 바꾸는 확장 프로그램이 있는지 보고 지웁니다.")


def look_extensions(data, out, add):
    wide_ones, own, pushed, forced, away = [], [], [], [], []
    for key, one in list(part(data, "extensions", "settings").items())[:300]:
        place = one.get("location") if isinstance(one, dict) else None
        if not re.fullmatch(r"[a-p]{32}", key) or not isinstance(place, int) or place in (0, 5, 10):
            continue
        manifest, active = part(one, "manifest"), part(one, "active_permissions")
        name = clean(manifest["name"], 60) if isinstance(manifest.get("name"), str) and not manifest["name"].startswith("__MSG_") else ""
        label = f"{name or '이름 없음'} ({key})"
        on = not one.get("disable_reasons") and one.get("state") != 0
        hosts = [h for k in ("explicit_host", "scriptable_host") for h in (active.get(k) if isinstance(active.get(k), list) else [])]
        wide = any(h in EVERYWHERE for h in hosts if isinstance(h, str))
        update = manifest.get("update_url")
        where = {1: "스토어나 파일", 2: "다른 프로그램", 3: "다른 프로그램", 6: "다른 프로그램", 4: "내 컴퓨터의 폴더", 8: "실행 명령", 7: "관리 정책", 9: "관리 정책"}.get(place, "알 수 없음")
        out.extensions.append((name or "이름 없음", key, where, day(one.get("first_install_time")) or "적혀 있지 않음", "켜짐" if on else "꺼짐", "모든 사이트" if wide else "일부"))
        if not on:
            continue
        if place in (4, 8):
            own.append((label, wide))
        elif place in (2, 3, 6):
            pushed.append(label)
        elif place in (7, 9):
            forced.append(label)
        elif isinstance(update, str) and not UPDATE_STORES.match(update):
            away.append(label)
        elif wide:
            wide_ones.append(label)
    if own:
        add(HIGH if any(w for _l, w in own) else MIDDLE, "스토어를 거치지 않은 확장 프로그램이 켜져 있음", [label + (": 모든 사이트를 읽고 바꿈" if w else "") for label, w in own], "컴퓨터에 있는 폴더를 그대로 불러온 것이라 아무도 심사하지 않았습니다. 악성 프로그램이 **로그인 쿠키를 훔치려고** 이렇게 넣기도 합니다. 직접 확장 프로그램을 만드는 사람에게는 정상입니다.", "만들거나 넣은 기억이 없으면 `chrome://extensions`에서 지우고, 백신으로 컴퓨터를 검사한 뒤 중요한 사이트에서 모두 로그아웃합니다.")
    if away:
        add(HIGH, "스토어가 아닌 곳에서 새 판을 받는 확장 프로그램", away, "그 서버의 주인이 언제든 코드를 바꿀 수 있습니다.", "회사가 직접 만든 것이 아니면 지웁니다.")
    if pushed:
        add(MIDDLE, "다른 프로그램이 넣은 확장 프로그램", pushed, "백신이나 공공기관의 보안 프로그램이 넣기도 하고, 공짜 프로그램에 끼어 온 광고이기도 합니다.", "모르는 이름이면 끄고, 함께 깔린 프로그램도 지웁니다.")
    if forced:
        add(MIDDLE, "관리 정책으로 넣어 지울 수 없는 확장 프로그램", forced, "회사나 학교의 컴퓨터라면 정상입니다. **내 컴퓨터인데 이렇다면** 악성 프로그램이 정책을 적어 둔 것일 수 있습니다.", "`chrome://policy`를 열어 누가 정했는지 봅니다. 내 컴퓨터라면 백신으로 검사하고 정책을 지웁니다.")
    if wide_ones:
        add(LOW, f"모든 사이트를 읽고 바꿀 수 있는 확장 프로그램 {len(wide_ones)}개", wide_ones, "광고 차단기와 번역기에는 필요한 힘입니다. 확장 프로그램이 다른 회사로 팔린 뒤 악성으로 바뀐 일이 여러 번 있었습니다.", "쓰지 않는 것은 지우고, 남기는 것은 '사이트 액세스'를 '클릭 시'로 줄입니다.")


def is_browser(text):
    """크롬 계열의 Preferences나 Secure Preferences인가."""
    if not re.match(r"\ufeff?\s*\{", text) or len(text) > 20_000_000:
        return False
    return bool('"content_settings"' in text and '"exceptions"' in text or '"protection"' in text and '"macs"' in text or '"extensions"' in text and '"active_permissions"' in text or '"startup_urls"' in text and '"restore_on_startup"' in text)


def stamp(text):
    return str(int((datetime.fromisoformat(text).replace(tzinfo=KST) - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1_000_000))


def prefs(notices=(), others=(), extensions=(), **more):
    """브라우저가 적는 모양의 설정. notices는 (주소, 날), others는 (종류, 주소, 날)."""
    rules = {"notifications": {f"{site},*": {"last_modified": stamp(when), "setting": 1} for site, when in notices}}
    for kind, site, when in others:
        rules.setdefault(kind, {})[f"{site},*"] = {"last_modified": stamp(when), "setting": 1}
    data = {"extensions": {"settings": dict(extensions)}, "profile": {"content_settings": {"exceptions": rules}, "name": "사용자 1"}, **more}
    return json.dumps(data, ensure_ascii=False, indent=1)


def extension(name, place, hosts=(), apis=(), store=True):
    return {"active_permissions": {"api": list(apis), "explicit_host": list(hosts), "manifest_permissions": [], "scriptable_host": []}, "disable_reasons": [], "from_webstore": store and place == 1, "location": place,
            "manifest": {"name": name, "manifest_version": 3, "version": "1.0", **({"update_url": "https://clients2.google.com/service/update2/crx"} if store else {})}, "path": name}


SAMPLES = {
    "alerts": ("바이러스 경고가 자꾸 뜨는 컴퓨터", prefs([("https://mail.google.com:443", "2025-03-02"), ("https://news.example:443", "2026-01-20"), ("https://pc-protect-alert.example:443", "2026-12-18"), ("https://a1.freemovie.top:443", "2026-12-18"), ("https://a2.freemovie.top:443", "2026-12-18"), ("https://a7.freemovie.top:443", "2026-12-19")],
               [("media_stream_camera", "https://meet.example:443", "2026-05-11"), ("media_stream_mic", "https://meet.example:443", "2026-05-11"), ("geolocation", "http://weather.example:80", "2024-08-01")], safebrowsing={"enabled": False}, homepage="https://search-plus.click/?id=1", homepage_is_newtabpage=False)),
    "extension": ("모르는 확장 프로그램", prefs(extensions=[("a" * 32, extension("Google Docs Helper", 4, ["<all_urls>"], ["cookies", "tabs"], store=False)), ("b" * 32, extension("광고 차단기", 1, ["<all_urls>"])), ("c" * 32, extension("보안 모듈", 3))])),
    "good": ("별일 없는 브라우저", prefs(others=[("media_stream_camera", "https://meet.example:443", "2026-05-11")], safebrowsing={"enabled": True})),
}
PLACES = [
    ("크롬 (윈도우)", r"%LOCALAPPDATA%\Google\Chrome\User Data\Default"), ("엣지 (윈도우)", r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default"), 
    ("크롬 (맥)", "~/Library/Application Support/Google/Chrome/Default"), ("크롬 (리눅스)", "~/.config/google-chrome/Default"),
]


def register(app):
    @app.route("/tools/browser", methods=["GET", "POST"])
    def browser_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_browser(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("browser_tool.html", looked=looked, error=error, samples=SAMPLES, places=PLACES)
