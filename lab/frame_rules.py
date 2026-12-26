"""한 페이지가 다른 페이지를 `iframe`으로 품을 때 브라우저가 따르는 규칙.

품을 수 있는지, 품은 창이 어느 출처로 도는지, 무엇을 할 수 있는지를 셈한다. 기대값은 진짜 크로미움에서 본 것이다.
"""

import re
from urllib.parse import urljoin, urlsplit

from lab.cookie_rules import site_of
from lab.referrer_rules import origin

SANDBOX = {
    "allow-scripts": "스크립트", "allow-same-origin": "제 출처로 돌기", "allow-forms": "폼 보내기", "allow-popups": "새 창 열기", "allow-popups-to-escape-sandbox": "연 창은 제한 없이", "allow-modals": "알림 창", "allow-top-navigation": "바깥 페이지를 다른 곳으로 보내기",
    "allow-top-navigation-by-user-activation": "누르면 바깥 페이지를 다른 곳으로 보내기", "allow-top-navigation-to-custom-protocols": "앱 열기", "allow-downloads": "내려받기", "allow-pointer-lock": "마우스 가두기", "allow-orientation-lock": "화면 방향 고정", "allow-presentation": "다른 화면에 띄우기",
    "allow-storage-access-by-user-activation": "쿠키를 쓰게 해 달라고 묻기",
}
# 처음 값이 `self`인 기능: 다른 출처의 창에는 allow로 넘겨야 된다
FEATURES = {"camera": "카메라", "microphone": "마이크", "geolocation": "위치", "display-capture": "화면 나누기", "fullscreen": "전체 화면", "clipboard-read": "클립보드 읽기", "clipboard-write": "클립보드 쓰기", "payment": "결제 창", "publickey-credentials-get": "패스키 로그인", "usb": "USB 기기", "autoplay": "저절로 재생"}
PORTS = {"http": 80, "https": 443}
SOURCE = re.compile(r"(?:([a-z][a-z0-9+.-]{0,30})://)?(\*|(?:\*\.)?[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63}){0,20}\.?)(?::(\d{1,5}|\*))?(/[^?#]*)?", re.I)
MEMBER = re.compile(r"[ \t]*([a-z*][a-z0-9_.*-]{0,60})(?:=(\*|[a-z][\w-]{0,40}|\"[^\"\\]{0,300}\"|\([^()]{0,1000}\)|\?[01]|-?\d{1,12}(?:\.\d{1,3})?))?((?:;[ \t]*[a-z*][\w.*-]{0,40}(?:=(?:\"[^\"\\]{0,300}\"|[^\s,;\"]{1,100}))?){0,5})[ \t]*(?:,|\Z)")
ITEM = re.compile(r"[A-Za-z*][\w!#$%&'*+.^`|~:/-]{0,300}|\"[^\"\\]{0,300}\"")


def csp_list(values):
    """CSP 헤더들 → 정책마다 {이름: [값]}. 쉼표로 이으면 정책 여러 개이고, 같은 이름은 처음 것만 듣는다."""
    policies = []
    for value in values:
        for one in value.split(","):
            rules = {}
            for part in one.split(";"):
                words = part.split()
                if words:
                    rules.setdefault(words[0].lower(), words[1:])
            if rules:
                policies.append(rules)
    return policies


def source_fits(source, url, own):
    """CSP의 출처 하나가 이 주소를 허락하는지. own은 정책을 준 페이지의 출처"""
    there, parts, low = origin(url), urlsplit(url), source.lower()
    if not there:
        return bool(parts.scheme) and low == parts.scheme.lower() + ":"
    if low == "*":
        return True
    if low == "'self'":
        return bool(own) and (there == own or there[1] == own[1] and own[0] == "http" and there[0] == "https" and (there[2] == own[2] or (own[2], there[2]) == (80, 443)))
    if re.fullmatch(r"[a-z][a-z0-9+.-]*:", low):
        return there[0] + ":" == low or (low, there[0]) == ("http:", "https")
    m = SOURCE.fullmatch(source)
    if not m:
        return False
    scheme, host, port, path = m[1] and m[1].lower(), m[2].lower(), m[3], m[4]
    want = scheme or (own[0] if own else "")
    if want and there[0] != want and (want, there[0]) != ("http", "https"):
        return False
    if host != "*" and (not there[1].endswith(host[1:]) if host.startswith("*.") else there[1] != host):
        return False
    if port != "*":
        usual = PORTS.get(there[0])
        if port is None and there[2] != usual or port and int(port) != there[2] and not (int(port) == 80 and there[2] == 443 and there[0] == "https"):
            return False
    if path and path != "/":
        at = parts.path or "/"
        if not (at.startswith(path) if path.endswith("/") else at == path):
            return False
    return True


def allowed(sources, url, own):
    return any(source_fits(s, url, own) for s in sources)


def loads(policies, target, own):
    """부모의 CSP가 이 주소를 품게 두는지 → (되는지, 막은 지시)"""
    for rules in policies:
        name = next((n for n in ("frame-src", "child-src", "default-src") if n in rules), None)
        if name and not allowed(rules[name], target, own):
            return False, f"{name} {' '.join(rules[name])}".strip()
    return True, ""


def framed(options, policies, page, target):
    """품어지는 페이지가 품기는 것을 허락하는지 → (되는지, 까닭). options는 X-Frame-Options 값들"""
    child, ancestors = origin(target), [r["frame-ancestors"] for r in policies if "frame-ancestors" in r]
    if ancestors:
        for sources in ancestors:
            if not allowed(sources, "{}://{}:{}/".format(*origin(page)), child):
                return False, f"`frame-ancestors {' '.join(sources)}`"
        return True, "`frame-ancestors`가 허락합니다." + (" 이것이 있으면 `X-Frame-Options`는 보지 않습니다." if options else "")
    words = {w.strip().lower() for v in options for w in v.split(",")}
    if not words:
        return True, "막는 헤더가 없습니다."
    if len(words) > 1 and words & {"deny", "sameorigin", "allowall"}:
        return False, "`X-Frame-Options`에 서로 다른 값이 있어"
    if words == {"deny"}:
        return False, "`X-Frame-Options: DENY`"
    if words == {"sameorigin"}:
        return (True, "`SAMEORIGIN`이고 같은 출처입니다.") if child == origin(page) else (False, "`X-Frame-Options: SAMEORIGIN`인데 출처가 달라")
    return True, "`X-Frame-Options`의 값을 브라우저가 몰라 없는 것과 같습니다."


def flags(attribute, policies):
    """실제로 듣는 sandbox의 허락들. 제한이 아예 없으면 None"""
    sets = [set(attribute.lower().split())] if attribute is not None else []
    sets += [{w.lower() for w in r["sandbox"]} for r in policies if "sandbox" in r]
    if not sets:
        return None
    left = set(SANDBOX)
    for words in sets:
        if words & {"allow-top-navigation", "allow-popups"}:
            words = words | {"allow-top-navigation-to-custom-protocols"}
        left &= words
    return left


def moves_alone(attribute, left, there, page):
    """누르지 않아도 창이 바깥 페이지를 다른 곳으로 보낼 수 있는지. left는 flags의 답"""
    if left is not None and "allow-top-navigation" not in left:
        return False
    return there == page or attribute is not None and "allow-top-navigation" in attribute.lower().split()


def moves_clicked(left):
    """눌렀을 때 창이 바깥 페이지를 보낼 수 있는지"""
    return left is None or bool(left & {"allow-top-navigation", "allow-top-navigation-by-user-activation"})


def permissions(values):
    """Permissions-Policy 헤더 → {기능: [값]}. 한 곳이라도 틀리면 헤더 전체를 버리므로 None"""
    text, found, at = ", ".join(values).strip(" \t"), {}, 0
    if not text:
        return {}
    while at < len(text):
        m = MEMBER.match(text, at)
        if not m or m.end() == at:
            return None
        value = m[2]
        if value is None or value[0] in "?-0123456789":  # 종류가 다른 값은 빈 목록과 같다
            found[m[1]] = []
        elif value.startswith("("):
            inner = value[1:-1].strip(" ")
            if inner and not all(ITEM.fullmatch(w) for w in inner.split()):
                return None
            found[m[1]] = inner.split()
        else:
            found[m[1]] = [value]
        at = m.end()
        if at == len(text) and text.endswith(","):
            return None
    return found


def in_list(items, there, own, word="self"):
    """Permissions-Policy의 목록에 이 출처가 드는지. there가 None이면 이름 없는 출처. allow 속성에서는 'self'처럼 따옴표가 있어야 한다"""
    for item in items:
        if item == "*":
            return True
        if item == word and there == own:
            return True
        if there and (word != "self" or item.startswith('"')) and origin_fits(item.strip('"'), there):
            return True
    return False


def origin_fits(item, there):
    try:
        given = origin(item.replace("://*.", "://w."))
    except ValueError:
        return False
    if not given:
        return False
    if "://*." in item:
        return given[0] == there[0] and given[2] == there[2] and there[1].endswith(given[1][1:])
    return given == there


def allow_list(attribute):
    """iframe의 allow 속성 → {기능: [값]}"""
    found = {}
    for part in re.split(r"[;,]", attribute or ""):
        words = part.split()
        if words:
            found.setdefault(words[0].lower(), words[1:] or ["'src'"])
    return found


def feature(name, page, there, src, header, attribute, full, child, boxed=True):
    """품은 창에서 이 기능을 쓸 수 있는지 → (되는지, 까닭)

    page, src는 부모와 주소의 출처, there는 실제로 도는 출처(이름이 없으면 None), header와 child는 두 응답의 Permissions-Policy.
    boxed는 이름 없는 출처가 태그의 sandbox 때문인지(아니면 받은 응답의 CSP sandbox 때문이고, 그때는 'src'가 맞지 않는다)
    """
    if name in header and not in_list(header[name], page, page):
        return False, "부모의 `Permissions-Policy`가 부모에게도 막았습니다."
    if name in header and not in_list(header[name], there, page):
        return False, "부모의 `Permissions-Policy`에 이 창의 출처가 없습니다."
    given = allow_list(attribute)
    if name == "fullscreen" and full and name not in given:
        given[name] = ["*"]
    if name in given:
        items = [i.lower() if i.startswith("'") else i for i in given[name]]
        if not ("'src'" in items and (there == src or there is None and boxed) or in_list([i for i in items if i != "'none'"], there, page, "'self'")):
            return False, "`allow`에 적은 출처가 아닙니다."
    elif there != page:
        return False, "다른 출처의 창에는 `allow`로 넘겨야 합니다."
    if name in child and not in_list(child[name], there, there):
        return False, "품어진 페이지가 스스로 껐습니다."
    return True, "`allow`로 넘겨받았습니다." if name in given else "같은 출처라 그대로 씁니다."


def same_site(a, b):
    return a[0] == b[0] and site_of(a[1]) == site_of(b[1])


def target_of(page, src):
    try:
        return urljoin(page, src.strip())
    except ValueError:
        return ""
