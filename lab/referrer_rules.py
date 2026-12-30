"""Referer의 규칙: 이 페이지에서 나가는 요청에 어느 주소가 실리는지. 진짜 크로미움과 견주어 맞추었다."""

import re
from urllib.parse import urlsplit

NONE, ORIGIN, FULL = "안 보냄", "사이트 이름만", "주소 전체"
DEFAULT = "strict-origin-when-cross-origin"
POLICIES = {"no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin", "origin-when-cross-origin", DEFAULT, "unsafe-url"}
OLD = {"never": "no-referrer", "default": DEFAULT, "always": "unsafe-url", "origin-when-crossorigin": "origin-when-cross-origin"}
LONGEST = 4096  # 이보다 길면 사이트 이름만 보낸다


def policy_of(value):
    """헤더에서 고른 정책. 쉼표로 나눈 것 가운데 아는 마지막 것. 없으면 빈 글."""
    known = [w for w in ((value or "")[:2000].lower().split(",")) if w.strip(" \t") in POLICIES]
    return known[-1].strip(" \t") if known else ""


def tagged(value, old=True):
    """meta나 referrerpolicy에 적은 정책. 쉼표로 여럿을 적거나 빈칸을 두면 듣지 않는다. script와 link만 빼고 옛 이름도 안다."""
    word = (value or "").lower()
    return old and OLD.get(word) or (word if word in POLICIES else "")


def origin(url):
    """(scheme, host, port). 웹 주소가 아니면 None"""
    try:
        found = urlsplit(url)
        if found.scheme.lower() not in ("http", "https") or not found.hostname:
            return None
        return found.scheme.lower(), found.hostname, found.port or (443 if found.scheme.lower() == "https" else 80)
    except ValueError:
        return None


def named(url):
    scheme, host, port = origin(url)
    return f"{scheme}://{f'[{host}]' if ':' in host else host}{'' if port == (443 if scheme == 'https' else 80) else f':{port}'}/"


def bare(url):
    """Referer에 실리는 모양: # 뒤와 사용자 이름을 뗀다."""
    found = urlsplit(url)
    return named(url).rstrip("/") + (found.path or "/") + (f"?{found.query}" if found.query or re.search(r"\?(?:#|\Z)", url) else "")


def carried(page, target, policy):
    """(얼마나, 실제로 실리는 글, 까닭)"""
    here, there = origin(page), origin(target)
    if not here or not there:
        return NONE, "", "웹 주소로 가는 요청이 아닙니다."
    same, down = here == there, here[0] == "https" and there[0] == "http"
    policy = policy or DEFAULT
    if policy == "no-referrer":
        return NONE, "", "`no-referrer`: 어디에도 보내지 않습니다."
    if policy == "same-origin" and not same:
        return NONE, "", "`same-origin`: 다른 출처에는 보내지 않습니다."
    if down and policy in ("strict-origin", DEFAULT, "no-referrer-when-downgrade"):
        return NONE, "", f"`{policy}`: https에서 평문으로 내려가는 요청에는 보내지 않습니다."
    if policy in ("origin", "strict-origin"):
        return ORIGIN, named(page), f"`{policy}`: 언제나 사이트 이름만 보냅니다."
    if policy in ("origin-when-cross-origin", DEFAULT) and not same:
        return ORIGIN, named(page), f"`{policy}`: 다른 출처에는 사이트 이름만 보냅니다."
    if len(bare(page)) > LONGEST:
        return ORIGIN, named(page), f"주소가 {LONGEST:,}자를 넘으면 사이트 이름만 보냅니다."
    return FULL, bare(page), "같은 출처라 주소 전체를 보냅니다." if same else f"`{policy}`: 다른 출처에도 주소 전체를 보냅니다."
