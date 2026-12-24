"""사이트 안에서 바로 보는 패킷 분석기.

진짜 네트워크를 캡처하지 않고, 미리 만들어 둔 '연습용 통신 기록'을 Wireshark처럼
목록·상세·필터로 보여 준다. 공격별로 로그인(HTTP), XSS, SQL 인젝션 세 가지 흐름을 담았다.
요청은 브라우저가 실제로 보내는 것처럼 URL 인코딩해서 보여 주고, 풀어 쓴 값도 함께 안내한다.
모든 데이터는 가짜이며 실제 주소·계정과 무관하다.
"""

import urllib.parse
from dataclasses import dataclass, field

from flask import abort, render_template, request

CLIENT = "10.0.0.5"
SERVER = "10.0.0.10"


@dataclass(frozen=True)
class Packet:
    no: int
    time: str
    src: str
    dst: str
    proto: str
    length: int
    info: str
    layers: list[tuple[str, str]] = field(default_factory=list)  # (계층, 설명)
    body: str | None = None  # HTTP 본문(Follow Stream에서 보임)
    search: str = ""  # 필터로 찾을 때 함께 검색하는 숨은 텍스트(풀어 쓴 값 등)


def _http_flow(name, title, desc, method, path, query, form, resp_line,
               resp_headers, resp_body, attack_note, req_note=""):
    """TCP 3-웨이 핸드셰이크 + HTTP 요청/응답 + 종료를 패킷 목록으로 만든다.
    query·form 은 {필드: 값} 또는 None. 전송 글자는 실제처럼 URL 인코딩한다."""
    cp, sp = 50512, 5000
    pkts = []

    def add(no, t, src, dst, proto, length, info, layers, body=None, search=""):
        pkts.append(Packet(no, t, src, dst, proto, length, info, layers, body, search))

    def tcp(a, b):
        return [("Ethernet", f"{a} → {b}"), ("IPv4", f"{a} → {b}"),
                ("TCP", f"{cp} → {sp}" if a == CLIENT else f"{sp} → {cp}")]

    # 요청 줄과 본문을 실제 전송 형태(URL 인코딩)로 만든다.
    target = path + ("?" + urllib.parse.urlencode(query) if query else "")
    req_line = f"{method} {target} HTTP/1.1"
    body_wire = urllib.parse.urlencode(form) if form else ""
    req_headers = [f"Host: {name}.practice.test"]
    if form:
        req_headers += ["Content-Type: application/x-www-form-urlencoded",
                        f"Content-Length: {len(body_wire.encode())}"]
    else:
        req_headers += ["User-Agent: Mozilla/5.0"]

    # 특수 글자가 인코딩됐으면 풀어 쓴 값을 함께 보여 준다.
    decoded = []
    for label, data in (("주소의 값", query), ("폼 데이터", form)):
        if data:
            raw = "&".join(f"{k}={v}" for k, v in data.items())
            wire = urllib.parse.urlencode(data)
            if wire != raw:
                decoded.append((f"{label}(풀어 쓰면)", raw))

    tcp_flags = lambda f: [("TCP 플래그", f)]
    add(1, "0.000000", CLIENT, SERVER, "TCP", 74, f"{cp} → {sp} [SYN] Seq=0 Win=64240",
        tcp(CLIENT, SERVER) + tcp_flags("SYN — 연결을 열자고 요청"))
    add(2, "0.000041", SERVER, CLIENT, "TCP", 74, f"{sp} → {cp} [SYN, ACK] Seq=0 Ack=1",
        tcp(SERVER, CLIENT) + tcp_flags("SYN+ACK — 좋다, 나도 연다"))
    add(3, "0.000072", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [ACK] Seq=1 Ack=1",
        tcp(CLIENT, SERVER) + tcp_flags("ACK — 연결 완료(3-웨이 핸드셰이크)"))

    req_text = req_line + "\r\n" + "\r\n".join(req_headers) + "\r\n\r\n" + body_wire
    req_info = req_line + (f"  ← {req_note}" if req_note else "")
    req_layers = (tcp(CLIENT, SERVER) + [("HTTP", req_line)]
                  + [("헤더", h) for h in req_headers]
                  + ([("폼 데이터", body_wire)] if form else [])
                  + [(lbl, val) for lbl, val in decoded])
    # 필터로 풀어 쓴 값(예: ' OR '1'='1')도 찾을 수 있게 숨은 검색 텍스트에 담는다.
    req_search = " ".join(val for _lbl, val in decoded)
    req_bytes = len(req_text.encode())
    add(4, "0.000210", CLIENT, SERVER, "HTTP", 66 + req_bytes, req_info, req_layers,
        body=req_text, search=req_search)
    add(5, "0.000255", SERVER, CLIENT, "TCP", 66, f"{sp} → {cp} [ACK] Seq=1 Ack={req_bytes + 1}",
        tcp(SERVER, CLIENT) + tcp_flags("ACK — 요청 잘 받음"))

    resp_text = resp_line + "\r\n" + "\r\n".join(resp_headers) + "\r\n\r\n" + (resp_body or "")
    add(6, "0.001090", SERVER, CLIENT, "HTTP", 66 + len(resp_text.encode()), resp_line,
        tcp(SERVER, CLIENT) + [("HTTP", resp_line)] + [("헤더", h) for h in resp_headers]
        + ([("본문", resp_body)] if resp_body else []), body=resp_text)
    add(7, "0.001140", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [ACK]",
        tcp(CLIENT, SERVER) + tcp_flags("ACK — 응답 잘 받음"))
    add(8, "0.001500", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [FIN, ACK]",
        tcp(CLIENT, SERVER) + tcp_flags("FIN — 연결을 닫자"))
    add(9, "0.001560", SERVER, CLIENT, "TCP", 66, f"{sp} → {cp} [FIN, ACK]",
        tcp(SERVER, CLIENT) + tcp_flags("FIN — 나도 닫는다"))

    follow = req_text + "\n\n" + resp_text
    return {"name": name, "title": title, "desc": desc, "attack_note": attack_note,
            "packets": pkts, "follow": follow, "decoded": decoded}


CAPTURES = {
    "login": _http_flow(
        "login", "로그인 (HTTP)",
        "암호화되지 않은 HTTP 로그인. 비밀번호가 패킷에 그대로 담겨 흐릅니다.",
        "POST", "/login", None, {"username": "alice", "password": "hunter2-demo"},
        "HTTP/1.1 302 Found", ["Location: /dashboard", "Set-Cookie: session=abc123; HttpOnly"], "",
        "HTTP는 암호화가 없어, 중간에서 보는 사람이 비밀번호(hunter2-demo)를 그대로 읽습니다. "
        "HTTPS였다면 이 내용은 암호문으로만 보입니다.",
        req_note="비밀번호가 그대로 보인다"),
    "xss": _http_flow(
        "xss", "반사형 XSS 공격",
        "검색어에 스크립트를 넣어 보낸 요청이 패킷에 그대로 남습니다.",
        "GET", "/search", {"q": "<script>alert(1)</script>"}, None,
        "HTTP/1.1 200 OK", ["Content-Type: text/html; charset=utf-8"],
        "<div>검색어: <script>alert(1)</script></div>",
        "주소의 q 값이 %3Cscript%3E...처럼 인코딩돼 보입니다(풀어 쓰면 <script>). "
        "응답 본문이 이 값을 그대로 담아 돌려주면(반사) 브라우저에서 실행됩니다.",
        req_note="검색어에 공격 코드가 보인다"),
    "sqli": _http_flow(
        "sqli", "SQL 인젝션 공격",
        "로그인 아이디에 SQL 조각을 넣은 요청이 패킷에 남습니다.",
        "POST", "/login", None, {"username": "' OR '1'='1' --", "password": "x"},
        "HTTP/1.1 200 OK", ["Content-Type: text/html; charset=utf-8"],
        "<p>환영합니다, admin 님</p>",
        "폼 데이터의 username 이 인코딩돼 보입니다(풀어 쓰면 ' OR '1'='1' --). "
        "응답이 로그인 성공(admin)이면 인젝션이 통한 것입니다.",
        req_note="아이디에 SQL 조각이 보인다"),
    "https": None,  # 아래에서 _https_flow 로 채운다
}


def _https_flow():
    """HTTPS(TLS) 로그인. 같은 로그인이지만 내용이 암호화되어 비밀번호가 보이지 않는다."""
    cp, sp = 50777, 443
    pkts = []

    def add(no, t, src, dst, proto, length, info, layers, body=None, search=""):
        pkts.append(Packet(no, t, src, dst, proto, length, info, layers, body, search))

    def base(a, b):
        return [("Ethernet", f"{a} → {b}"), ("IPv4", f"{a} → {b}"),
                ("TCP", f"{cp} → {sp}" if a == CLIENT else f"{sp} → {cp}")]

    add(1, "0.000000", CLIENT, SERVER, "TCP", 74, f"{cp} → {sp} [SYN]",
        base(CLIENT, SERVER) + [("TCP 플래그", "SYN — 연결을 열자")])
    add(2, "0.000040", SERVER, CLIENT, "TCP", 74, f"{sp} → {cp} [SYN, ACK]",
        base(SERVER, CLIENT) + [("TCP 플래그", "SYN+ACK")])
    add(3, "0.000071", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [ACK]",
        base(CLIENT, SERVER) + [("TCP 플래그", "ACK — 연결 완료")])
    add(4, "0.000300", CLIENT, SERVER, "TLSv1.3", 571, "Client Hello (SNI=shop.practice.test)",
        base(CLIENT, SERVER) + [("TLS", "Client Hello"),
                                ("설명", "암호화를 시작하자고 제안(어떤 암호를 쓸지 목록). SNI로 접속할 도메인만 평문으로 보인다")])
    add(5, "0.001200", SERVER, CLIENT, "TLSv1.3", 1484,
        "Server Hello, Change Cipher Spec, Application Data",
        base(SERVER, CLIENT) + [("TLS", "Server Hello + (암호화된) Application Data"),
                                ("설명", "TLS 1.3은 Server Hello 뒤부터 암호화된다. 인증서와 서버 Finished는 "
                                         "암호화된 Application Data 안에 들어 있어, 키가 없으면 내용이 안 보인다")])
    add(6, "0.002100", CLIENT, SERVER, "TLSv1.3", 130, "Change Cipher Spec, Application Data",
        base(CLIENT, SERVER) + [("TLS", "(암호화된) Application Data"),
                                ("설명", "클라이언트 Finished도 암호화되어 Application Data로 보인다. 이후 내용은 모두 암호화")])
    add(7, "0.002500", SERVER, CLIENT, "TLSv1.3", 289, "Application Data",
        base(SERVER, CLIENT) + [("TLS", "Application Data"),
                                ("설명", "키가 없으면 Wireshark엔 Application Data로만 보인다. 실제로는 다음에 빨리 붙기 위한 New Session Ticket(암호화됨)")])
    enc_req = "17 03 03 00 6d  8a f2 1c 9e 44 ... (암호화된 바이트 109개)"
    enc_resp = "17 03 03 00 59  2b c0 7d 11 e8 ... (암호화된 바이트 89개)"
    add(8, "0.003000", CLIENT, SERVER, "TLSv1.3", 180, "Application Data  ← 로그인이지만 암호화됨",
        base(CLIENT, SERVER) + [("TLS", "Application Data"),
                                ("내용", "암호화됨 — POST /login 과 비밀번호가 들어 있지만 볼 수 없다")],
        body=enc_req)
    add(9, "0.004100", SERVER, CLIENT, "TLSv1.3", 160, "Application Data (암호화된 응답)",
        base(SERVER, CLIENT) + [("TLS", "Application Data"), ("내용", "암호화됨 — 응답도 볼 수 없다")],
        body=enc_resp)
    add(10, "0.004500", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [FIN, ACK]",
        base(CLIENT, SERVER) + [("TCP 플래그", "FIN — 연결을 닫자")])
    follow = ("(이 대화는 TLS로 암호화되어 있습니다. TLS 1.3은 연결마다 새 세션 키를 쓰기 때문에, "
              "서버의 비밀키가 있어도 녹화한 통신은 풀 수 없습니다. 이 연결의 세션 키"
              "(예: 브라우저가 남기는 SSLKEYLOGFILE) 없이는 암호문만 보입니다.)")
    return {"name": "https", "title": "로그인 (HTTPS)",
            "desc": "같은 로그인이지만 TLS로 암호화됩니다. 비밀번호가 암호문이라 보이지 않습니다.",
            "attack_note": "HTTP(로그인 편)와 달리, HTTPS는 TLS 핸드셰이크 뒤 모든 내용이 암호화됩니다. "
                           "중간에서 보는 사람은 '어디에 접속했는지'(SNI) 정도만 알 뿐, 비밀번호는 볼 수 없습니다.",
            "packets": pkts, "follow": follow, "decoded": []}


CAPTURES["https"] = _https_flow()


def _matches(packet, flt):
    """간단 필터: http / tcp(둘 다 TCP 위에서 오감) / 그 밖은 글자 포함."""
    low = flt.lower()
    if low == "http":
        return packet.proto == "HTTP"
    if low in ("tls", "ssl"):
        return packet.proto.startswith("TLS")
    if low == "tcp":
        return packet.proto in ("TCP", "HTTP") or packet.proto.startswith("TLS")  # 모두 TCP 위
    return (low in packet.info.lower() or low in (packet.body or "").lower()
            or low in packet.search.lower())


def register(app):
    @app.get("/packets")
    def packets_index():
        caps = [(c["name"], c["title"], c["desc"]) for c in CAPTURES.values()]
        return render_template("packets_index.html", caps=caps)

    @app.get("/packets/<name>")
    def packets_view(name):
        cap = CAPTURES.get(name)
        if not cap:
            abort(404)
        flt = (request.args.get("filter") or "").strip()
        pkts = cap["packets"]
        if flt:
            pkts = [p for p in pkts if _matches(p, flt)]
        sel = request.args.get("pkt") or ""
        selected = next((p for p in cap["packets"] if str(p.no) == sel), None)
        show_follow = request.args.get("follow") == "1"
        return render_template("packets_view.html", cap=cap, packets=pkts,
                               selected=selected, flt=flt, show_follow=show_follow,
                               total=len(cap["packets"]))
