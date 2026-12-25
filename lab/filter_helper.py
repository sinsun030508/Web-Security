"""Wireshark 필터 만들기 도우미: 조건을 고르면 필터와 뜻을 보여 준다."""

import ipaddress
import re

from flask import render_template, request

from lab.pcap_base import filter_text

# (값, 이름, 필터)
PROTOCOLS = [("", "모두", ""), ("http", "HTTP", "http"), ("tls", "TLS(HTTPS)", "tls"), ("dns", "DNS", "dns"),
             ("arp", "ARP", "arp"), ("icmp", "핑(ICMP)", "icmp"), ("tcp", "TCP", "tcp"), ("udp", "UDP", "udp")]
METHODS = ("", "GET", "POST", "PUT", "DELETE")

EXAMPLES = [
    ("로그인 요청", 'http.request.method == "POST" && http.request.uri contains "login"',
     "HTTP라면 비밀번호가 보입니다."),
    ("주소에 스크립트를 넣은 요청", 'http.request.uri matches "(?i)(<|%3c)script"', "반사형 XSS를 찾습니다."),
    ("연결 시작만", "tcp.flags.syn == 1 && tcp.flags.ack == 0", "여러 포트로 이어지면 포트 스캔입니다."),
    ("거절된 연결", "tcp.flags.reset == 1", "닫힌 포트나 막힌 접속입니다."),
    ("오류 응답", "http.response.code >= 400", "404가 몰리면 숨은 페이지를 찾는 중일 수 있습니다."),
    ("쿠키를 주는 응답", "http.set_cookie", "HttpOnly와 SameSite가 붙어 있는지 보세요."),
    ("접속한 사이트 이름", "tls.handshake.extensions_server_name", "HTTPS여도 이름은 보입니다."),
    ("다시 보낸 패킷", "tcp.analysis.retransmission", "많으면 네트워크가 불안정한 것입니다."),
]


def build(form) -> tuple[str, list[str], str | None]:
    """(필터, 조건마다의 뜻, 오류)"""
    parts, means = [], []

    def add(text, meaning):
        parts.append(text)
        means.append(f"`{text}`: {meaning}")

    protocol = next((p for p in PROTOCOLS if p[0] == form.get("protocol", "")), PROTOCOLS[0])
    method = form.get("method", "")
    if method in METHODS[1:]:
        add(f'http.request.method == "{method}"', f"{method} 요청만")
    elif protocol[2]:
        add(protocol[2], f"{protocol[1]} 패킷만")
    for name, side, label in (("src", "src", "보낸 곳이"), ("dst", "dst", "받는 곳이")):
        value = form.get(name, "").strip()
        if value:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                return "", [], f"IP 주소가 올바르지 않습니다: {value[:60]}"
            add(f"{'ipv6' if address.version == 6 else 'ip'}.{side} == {address}", f"{label} {address}")
    port = form.get("port", "").strip()
    if port:
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            return "", [], "포트는 1에서 65535 사이의 숫자입니다."
        kind = "udp" if protocol[0] in ("udp", "dns") else "tcp"
        add(f"{kind}.port == {int(port)}", f"보내거나 받는 {kind.upper()} 포트가 {int(port)}")
    text = form.get("text", "").strip()[:80]
    if text:
        add(f'frame contains "{filter_text(text)}"', "패킷 안에 이 글자가 그대로 있음(대소문자 구분)")
    joined = " && ".join(parts)
    return (f"!({joined})" if joined and form.get("invert") else joined), means, None


def register(app):
    @app.get("/packets/filters")
    def packets_filters():
        result, means, error = build(request.args)
        return render_template("packets_filters.html", form=request.args, result=result, means=means, error=error,
                               protocols=PROTOCOLS, methods=METHODS, examples=EXAMPLES)
