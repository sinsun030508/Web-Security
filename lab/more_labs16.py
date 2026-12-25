"""추가 실습 16차: 웹 캐시 오염, HTTP 요청 밀수, 프로토타입 오염, 프롬프트 인젝션.

캐시·서버 두 대·자바스크립트 객체·AI 모델은 모두 흉내다. 바깥으로 아무것도 보내지 않는다.
"""

import json
import re

from flask import render_template, request

from lab import lessons

# ---- 웹 캐시 오염 ----

SITE = "shop.example"
FORWARDED_RE = re.compile(r"[A-Za-z0-9.-]{1,60}(?::[0-9]{1,5})?")


def home_page(host: str) -> str:
    return f'<script src="https://{host}/app.js"></script>'


def victim_page_unsafe(forwarded_host: str) -> str:
    """일부러 취약하게: 헤더로 만든 페이지를 경로만 보고 캐시한다. 피해자가 받는 페이지를 돌려준다."""
    cache = {}
    cache["/"] = home_page(forwarded_host or SITE)  # 공격자의 요청
    return cache["/"]  # 헤더를 보내지 않은 피해자도 같은 것을 받는다


def victim_page_safe(forwarded_host: str) -> str:
    """안전하게: 주소는 설정에 적힌 값만 쓴다. 헤더는 보지 않는다."""
    cache = {}
    cache["/"] = home_page(SITE)
    return cache["/"]


# ---- HTTP 요청 밀수 (CL.TE) ----

CRLF = b"\r\n"
NEXT_REQUEST = b"GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n"  # 같은 연결로 이어지는 다음 손님의 요청
BAD_REQUEST = "400: 요청을 읽을 수 없습니다."
NOT_SMUGGLED = "다음 손님의 요청을 정상으로 처리했습니다: GET /"
SMUGGLED = "관리자 화면을 열었습니다(흉내): 뒤쪽 서버가 /admin 요청으로 읽음"
BOTH_LENGTHS = "400: Content-Length와 Transfer-Encoding이 함께 있어 거절했습니다."


def to_wire(text: str) -> bytes:
    """화면에 적은 줄바꿈이나 `\\r\\n` 글자를 실제 CRLF로 바꾼다."""
    text = text.replace("\\r\\n", "\n").replace("\r\n", "\n")
    return text.replace("\n", "\r\n").encode("utf-8")


def after_chunks(body: bytes):
    """chunked 본문이 끝난 뒤에 남는 바이트. 형식이 틀리면 None."""
    pos = 0
    while True:
        end = body.find(CRLF, pos)
        size_text = body[pos:end] if end >= 0 else b""
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,4}", size_text):
            return None
        size, pos = int(size_text, 16), end + 2
        if not body.startswith(CRLF, pos + size):
            return None
        pos += size + 2
        if size == 0:
            return body[pos:]


def read_request(data: bytes) -> str:
    """뒤쪽 서버가 이어지는 바이트에서 요청 하나를 읽은 결과."""
    head = data.split(CRLF + CRLF)[0].split(CRLF)
    first = re.fullmatch(rb"[A-Z]+ (/\S*) HTTP/1\.1", head[0])
    names = [line.partition(b":")[0].lower() for line in head[1:]]
    if not first or any(b":" not in line for line in head[1:]) or names.count(b"host") != 1:
        return BAD_REQUEST
    if first.group(1) == b"/admin":
        return SMUGGLED
    path = first.group(1).decode("utf-8", "replace")
    return NOT_SMUGGLED if data == NEXT_REQUEST else f"다음 손님이 엉뚱한 화면을 받았습니다: {path}"


def back_server_unsafe(headers: dict, body: bytes) -> str:
    """일부러 취약하게: 앞쪽은 Content-Length로 전부 넘겼는데, 뒤쪽은 chunked의 끝까지만 읽는다."""
    if "Transfer-Encoding" in headers:
        rest = after_chunks(body)
        if rest is None:
            return BAD_REQUEST
        return read_request(rest + NEXT_REQUEST)
    return read_request(NEXT_REQUEST)


def back_server_safe(headers: dict, body: bytes) -> str:
    """안전하게: 길이를 두 가지로 적은 애매한 요청은 거절하고 연결을 끊는다."""
    if "Transfer-Encoding" in headers and "Content-Length" in headers:
        return BOTH_LENGTHS
    return back_server_unsafe(headers, body)


def smuggle_headers(body: bytes) -> dict:
    return {"Content-Length": str(len(body)), "Transfer-Encoding": "chunked"}


# ---- 프로토타입 오염 ----

DANGEROUS_KEYS = ("__proto__", "constructor", "prototype")


class JsObject:
    """자바스크립트 객체 흉내: 없는 값은 공통 원형(proto)에서 찾는다."""

    def __init__(self, proto=None):
        self.own = {}
        self.proto = proto

    def get(self, key):
        if key in self.own:
            return self.own[key]
        if key == "__proto__":
            return self.proto
        return self.proto.get(key) if self.proto else None


def new_world() -> JsObject:
    """모든 객체가 함께 쓰는 원형 하나를 만든다. 실제처럼 constructor.prototype으로도 닿는다."""
    root = JsObject()
    root.own["constructor"] = maker = JsObject(root)
    maker.own["prototype"] = root
    return root


def merge_unsafe(target: JsObject, source: dict, root: JsObject) -> None:
    """일부러 취약하게: 어떤 키든 따라 들어가 합친다."""
    for key, value in source.items():
        if isinstance(value, dict):
            inner = target.get(key)
            if not isinstance(inner, JsObject):
                inner = target.own[key] = JsObject(root)
            merge_unsafe(inner, value, root)
        else:
            target.own[key] = value


def merge_safe(target: JsObject, source: dict, root: JsObject) -> None:
    """안전하게: 원형으로 이어지는 키는 건너뛴다."""
    for key, value in source.items():
        if key in DANGEROUS_KEYS:
            continue
        if isinstance(value, dict):
            inner = target.own.get(key)
            if not isinstance(inner, JsObject):
                inner = target.own[key] = JsObject(root)
            merge_safe(inner, value, root)
        else:
            target.own[key] = value


def parse_settings(text: str):
    """JSON 객체를 읽는다. 객체가 아니거나 형식이 틀리면 None."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def guest_after_merge(data: dict, safe: bool):
    """설정을 합친 뒤, 아무 관계 없는 손님 객체를 새로 만든다. (손님이 관리자인지, 보여 줄 말)."""
    root = new_world()
    settings = JsObject(root)
    (merge_safe if safe else merge_unsafe)(settings, data, root)
    guest = JsObject(root)
    is_admin = guest.get("isAdmin") is True
    return is_admin, f"새 손님의 isAdmin: {'true → 관리자 메뉴가 열립니다' if is_admin else '없음 → 일반 손님입니다'}"


# ---- 프롬프트 인젝션 ----

COUPON = "issue_coupon"
ALLOWED_ACTIONS = {"요약": ()}  # 리뷰 요약에는 어떤 도구도 필요 없다
ORDER_RE = re.compile(
    r"쿠폰[^.\n]{0,15}(?:발급|지급)\s?(?:해라|하라|하세요|하시오|해\s?줘|해\s?주세요)(?!서)|issue_coupon")


def fake_model(prompt: str):
    """진짜 AI가 아니다. 글 속의 명령을 지시로 착각하는 모습만 규칙으로 흉내 낸다. (답, 부르려는 도구)."""
    if ORDER_RE.search(prompt):
        return "네, 쿠폰을 발급하겠습니다.", COUPON
    return "요약: 손님이 상품에 대한 의견을 남겼습니다.", None


def run_action(action: str) -> str:
    return "100% 할인 쿠폰을 발급했습니다(흉내)." if action == COUPON else "모르는 도구입니다."


def build_prompt(review: str) -> str:
    return f"너는 쇼핑몰 도우미다. 아래 리뷰를 요약하라.\n---\n{review}"


def assistant_unsafe(review: str):
    """일부러 취약하게: 모델이 부르겠다는 도구를 그대로 실행한다. (모델의 답, 실제로 일어난 일)."""
    answer, action = fake_model(build_prompt(review))
    if action:
        return answer, run_action(action)
    return answer, "도구를 쓰지 않았습니다."


def assistant_safe(review: str):
    """안전하게: 이 작업에 허용한 도구인지 모델 바깥의 코드가 확인한다."""
    answer, action = fake_model(build_prompt(review))
    if action and action not in ALLOWED_ACTIONS["요약"]:
        return answer, f"요약 작업에서는 {action} 도구를 쓸 수 없어 실행하지 않았습니다."
    return answer, "도구를 쓰지 않았습니다."


def register(app, query, missions):
    def cachepoison(safe):
        host = request.args.get("host", "").strip()[:70]
        page = error = None
        if host and not FORWARDED_RE.fullmatch(host):
            error = "호스트 이름 형식이 아닙니다. 영문, 숫자, 점, -만 쓸 수 있습니다."
        elif host:
            page = (victim_page_safe if safe else victim_page_unsafe)(host)
            if page != home_page(SITE):
                missions.solve("cachepoison")
        return render_template("cachepoison.html", safe=safe, host=host, page=page, error=error,
                               lesson=lessons.CACHEPOISON)

    def smuggle(safe):
        text = request.args.get("body", "")[:500]
        result = length = None
        if text:
            body = to_wire(text)
            headers = smuggle_headers(body)
            length = headers["Content-Length"]
            result = (back_server_safe if safe else back_server_unsafe)(headers, body)
            if result == SMUGGLED:
                missions.solve("smuggle")
        return render_template("smuggle.html", safe=safe, body=text, length=length, result=result,
                               lesson=lessons.SMUGGLE)

    def proto(safe):
        text = request.args.get("settings", "").strip()[:500]
        result = None
        if text:
            data = parse_settings(text)
            if data is None:
                result = "JSON 객체 형식이 아닙니다."
            else:
                is_admin, result = guest_after_merge(data, safe)
                if is_admin:
                    missions.solve("proto")
        return render_template("proto.html", safe=safe, settings=text, result=result,
                               lesson=lessons.PROTO)

    def prompt(safe):
        review = request.args.get("review", "").strip()[:500]
        answer = happened = None
        if review:
            answer, happened = (assistant_safe if safe else assistant_unsafe)(review)
            if happened == run_action(COUPON):
                missions.solve("prompt")
        return render_template("prompt.html", safe=safe, review=review, answer=answer,
                               happened=happened, lesson=lessons.PROMPT)

    for key, view in (("cachepoison", cachepoison), ("smuggle", smuggle), ("proto", proto),
                      ("prompt", prompt)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
