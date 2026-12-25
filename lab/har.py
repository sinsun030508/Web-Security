"""브라우저 개발자 도구의 Network 탭에서 저장한 HAR 파일 읽기.

HAR은 브라우저가 스스로 적은 통신 기록이라, HTTPS도 키 없이 내용이 그대로 들어 있다.
그래서 로그인 쿠키나 비밀번호가 담겨 있을 수 있다. 다른 사람에게 주면 안 되는 파일이다.
"""

import base64
import binascii
import json
import re
import urllib.parse
from collections import Counter
from datetime import datetime

from lab.pcap_reader import CaptureError

BROWSER = "내 브라우저"
MAX_ENTRIES = 20_000
NOT_HAR = "HAR 파일이 아니거나 중간에 끊긴 파일입니다. Network 탭에서 다시 저장해 주세요."


def looks_like_har(data: bytes) -> bool:
    return data[:100].removeprefix(b"\xef\xbb\xbf").lstrip()[:1] == b"{"


def load(data: bytes) -> tuple[list[tuple[float, dict]], bool]:
    """시간순 [(시각, 요청 기록)]과, 너무 많아 뒤를 잘랐는지."""
    try:
        entries = _dict(_dict(json.loads(data.decode("utf-8-sig", "replace"))).get("log")).get("entries")
    except (ValueError, RecursionError):
        raise CaptureError(NOT_HAR) from None
    if not isinstance(entries, list):
        raise CaptureError(NOT_HAR)
    found, now = [], 0.0
    for entry in entries[:MAX_ENTRIES]:
        try:
            now = datetime.fromisoformat(_text(_dict(entry).get("startedDateTime")).replace("Z", "+00:00")).timestamp()
        except (ValueError, OverflowError, OSError):
            pass  # 시각을 모르면 바로 앞 요청과 같은 때로 둔다
        if _address(entry):
            found.append((now, entry))
    if not found:
        raise CaptureError("HTTP 요청이 하나도 없는 HAR 파일입니다.")
    return sorted(found, key=lambda pair: pair[0]), len(entries) > MAX_ENTRIES


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _text(value) -> str:
    """글자가 아니면 빈 글. 짝이 깨진 유니코드는 물음표로 바꾼다."""
    return value.encode("utf-8", "replace").decode() if isinstance(value, str) else ""


def _address(entry):
    try:
        parts = urllib.parse.urlsplit(_text(_dict(_dict(entry).get("request")).get("url")))
        _ = parts.port  # 잘못된 포트면 ValueError
    except ValueError:
        return None
    return parts if parts.scheme in ("http", "https", "ws", "wss") and parts.hostname else None


def _headers(side) -> list[tuple[str, str]]:
    """브라우저에 따라 같은 이름의 헤더 여러 개를 줄바꿈으로 합쳐 적는다."""
    return [(name, value) for h in map(_dict, _list(side.get("headers")))
            if (name := _text(h.get("name")).strip().lower()) and name[0] != ":"
            for value in _text(h.get("value")).split("\n")]


def _reply_body(content) -> tuple[bytes, bool]:
    """(본문, 원래 바이트 그대로인지)"""
    text = _text(content.get("text"))
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text), True
        except (binascii.Error, ValueError):
            return b"", False
    return text.encode(), False


def version(entry) -> str:
    """HTTP/2.0, h2, http/2.0처럼 브라우저마다 다른 이름을 하나로 맞춘다."""
    text = _text(_dict(entry.get("request")).get("httpVersion")).lower()
    text = text or _text(_dict(entry.get("response")).get("httpVersion")).lower()
    number = re.fullmatch(r"(?:http/|h)([123](?:\.[01])?)", text)
    return f"HTTP/{number.group(1).removesuffix('.0') if number else '?'}"


def read_messages(entries, Message, body_params, parse_pairs) -> tuple[list, set[int]]:
    """요청 기록을 패킷에서 읽은 것과 같은 모양(Message)으로 바꾼다. 번호는 시간순으로 센 것이다.
    원래 바이트가 그대로 남은 응답의 번호도 돌려준다."""
    found, exact = [], set()
    for no, (ts, entry) in enumerate(entries, 1):
        request, response = _dict(entry.get("request")), _dict(entry.get("response"))
        parts, posted, content = _address(entry), _dict(request.get("postData")), _dict(response.get("content"))
        secure = parts.scheme in ("https", "wss")
        host = parts.netloc.rpartition("@")[2]
        headers, query = _headers(request), parse_pairs(parts.query)
        body = _text(posted.get("text")).encode()
        kind = dict(headers).get("content-type") or _text(posted.get("mimeType"))
        params = body_params(kind, body) if body else [
            (_text(p.get("name")), _text(p.get("value"))) for p in map(_dict, _list(posted.get("params"))[:1000])
            if not p.get("fileName")]
        reply_body, whole = _reply_body(content)
        # HAR의 본문은 압축을 푼 것이라, 원래의 압축 방식과 길이는 맞지 않는다.
        reply_headers = [(n, v) for n, v in _headers(response) if n not in ("content-encoding", "content-length")]
        size = content.get("size")
        if type(size) is int and size > len(reply_body):
            reply_headers.append(("content-length", str(size)))  # 본문이 빠졌거나 잘렸다
        status = response.get("status")
        status = status if type(status) is int and 100 <= status <= 999 else 0
        message = Message(
            no, ts, BROWSER, f"{parts.hostname}:{parts.port or (443 if secure else 80)}",
            re.sub(r"[^A-Z]", "", _text(request.get("method")).upper())[:20] or "?", host[:200],
            urllib.parse.unquote(parts.path) or "/", query + params, headers, query, status=status,
            response_no=no if status else 0, body=body, reply_headers=reply_headers, reply_body=reply_body,
            encrypted=secure, http2=version(entry) != "HTTP/1.1")
        if whole:
            exact.add(no)
        found.append(message)
        found += _websocket(message, entry, Message, body_params)
    return found, exact


def _websocket(opening, entry, Message, body_params) -> list:
    """크롬은 웹소켓으로 주고받은 글을 _webSocketMessages에 적는다."""
    found = []
    for item in map(_dict, _list(entry.get("_webSocketMessages"))[:5000]):
        text, mine = _text(item.get("data"))[:200_000], item.get("type") == "send"
        if item.get("opcode") == 2:
            text = "(글자가 아닌 데이터)"
        if mine or not found:
            params = (body_params("application/json", text.encode()) or [("메시지", text)]) if mine else []
            at = item.get("time")
            ts = float(at) if type(at) in (int, float) and 0 < at < 1e11 else opening.ts
            found.append(Message(opening.no, ts, opening.client, opening.server, "WS", opening.host, opening.path,
                                 params, [], [], body=text.encode() if mine else b"", encrypted=opening.encrypted))
        if not mine:
            found[-1].response_no = opening.no
            found[-1].reply_body += text.encode() + b"\n"
    return found


def notes(messages) -> list[str]:
    found = ["브라우저가 저장한 기록(HAR)이라 HTTPS 내용도 보입니다. 로그인 정보가 들어 있을 수 있으니 파일을 남에게 주지 마세요."]
    if not any(n in ("cookie", "set-cookie", "authorization")
               for m in messages for n, _v in m.headers + m.reply_headers):
        found.append("쿠키와 인증 헤더가 하나도 없습니다. 브라우저가 저장할 때 뺐을 수 있어, 쿠키에 관한 문제는 찾지 못합니다.")
    if not any(m.reply_body for m in messages):
        found.append("응답 본문이 없어 공격이 통했는지 판정하기 어렵습니다. 내용까지 저장하는 메뉴로 다시 저장해 주세요.")
    if any(not m.body and not m.params and "multipart" in dict(m.headers).get("content-type", "") for m in messages):
        found.append("올린 파일의 내용이 기록에 빠져 있어, 올린 파일은 검사하지 못했습니다.")
    return found


def hosts(messages) -> list[tuple[str, str, int]]:
    seen = Counter(m.server.rpartition(":")[0] for m in messages)
    return [(BROWSER, host, count) for host, count in seen.most_common(20)]
