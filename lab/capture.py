"""사이트 안에서 바로 보는 패킷 분석기.

진짜 네트워크를 캡처하지 않고, 미리 만들어 둔 '연습용 통신 기록'을 Wireshark처럼
목록·상세·필터로 보여 준다. 공격별로 로그인(HTTP), XSS, SQL 인젝션 세 가지 흐름을 담았다.
모든 데이터는 가짜이며 실제 주소·계정과 무관하다.
"""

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


def _http_flow(name, title, desc, req_line, req_headers, req_body,
               resp_line, resp_headers, resp_body, attack_note):
    """TCP 3-웨이 핸드셰이크 + HTTP 요청/응답 + 종료를 패킷 목록으로 만든다."""
    cp, sp = 50512, 5000  # 클라이언트/서버 포트
    pkts = []

    def add(no, t, src, dst, proto, length, info, layers, body=None):
        pkts.append(Packet(no, t, src, dst, proto, length, info, layers, body))

    tcp = lambda a, b: [("Ethernet", f"{a} → {b}"), ("IPv4", f"{a} → {b}"),
                        ("TCP", f"{cp} → {sp}" if a == CLIENT else f"{sp} → {cp}")]
    add(1, "0.000000", CLIENT, SERVER, "TCP", 74, f"{cp} → {sp} [SYN] Seq=0 Win=64240",
        tcp(CLIENT, SERVER) + [("TCP 플래그", "SYN — 연결을 열자고 요청")])
    add(2, "0.000041", SERVER, CLIENT, "TCP", 74, f"{sp} → {cp} [SYN, ACK] Seq=0 Ack=1",
        tcp(SERVER, CLIENT) + [("TCP 플래그", "SYN+ACK — 좋다, 나도 연다")])
    add(3, "0.000072", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [ACK] Seq=1 Ack=1",
        tcp(CLIENT, SERVER) + [("TCP 플래그", "ACK — 연결 완료(3-웨이 핸드셰이크)")])

    req_text = req_line + "\r\n" + "\r\n".join(req_headers) + "\r\n\r\n" + (req_body or "")
    add(4, "0.000210", CLIENT, SERVER, "HTTP", 60 + len(req_text),
        req_line + ("  ← 비밀번호가 그대로 보인다" if req_body and "password" in req_body else ""),
        tcp(CLIENT, SERVER) + [("HTTP", req_line)] + [("헤더", h) for h in req_headers]
        + ([("폼 데이터", req_body)] if req_body else []),
        body=req_text)
    add(5, "0.000255", SERVER, CLIENT, "TCP", 66, f"{sp} → {cp} [ACK] Seq=1 Ack={len(req_text)}",
        tcp(SERVER, CLIENT) + [("TCP 플래그", "ACK — 요청 잘 받음")])

    resp_text = resp_line + "\r\n" + "\r\n".join(resp_headers) + "\r\n\r\n" + (resp_body or "")
    add(6, "0.001090", SERVER, CLIENT, "HTTP", 60 + len(resp_text), resp_line,
        tcp(SERVER, CLIENT) + [("HTTP", resp_line)] + [("헤더", h) for h in resp_headers]
        + ([("본문", resp_body)] if resp_body else []),
        body=resp_text)
    add(7, "0.001140", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [ACK]",
        tcp(CLIENT, SERVER) + [("TCP 플래그", "ACK — 응답 잘 받음")])
    add(8, "0.001500", CLIENT, SERVER, "TCP", 66, f"{cp} → {sp} [FIN, ACK]",
        tcp(CLIENT, SERVER) + [("TCP 플래그", "FIN — 연결을 닫자")])
    add(9, "0.001560", SERVER, CLIENT, "TCP", 66, f"{sp} → {cp} [FIN, ACK]",
        tcp(SERVER, CLIENT) + [("TCP 플래그", "FIN — 나도 닫는다")])

    follow = req_text + "\n\n" + resp_text
    return {"name": name, "title": title, "desc": desc, "attack_note": attack_note,
            "packets": pkts, "follow": follow}


CAPTURES = {
    "login": _http_flow(
        "login", "로그인 (HTTP)",
        "암호화되지 않은 HTTP 로그인. 비밀번호가 패킷에 그대로 담겨 흐릅니다.",
        "POST /login HTTP/1.1",
        ["Host: shop.practice.test", "Content-Type: application/x-www-form-urlencoded",
         "Content-Length: 37"],
        "username=alice&password=hunter2-demo",
        "HTTP/1.1 302 Found", ["Location: /dashboard", "Set-Cookie: session=abc123; HttpOnly"],
        "",
        "HTTP는 암호화가 없어, 중간에서 보는 사람이 비밀번호(hunter2-demo)를 그대로 읽습니다. "
        "HTTPS였다면 이 내용은 암호문으로만 보입니다."),
    "xss": _http_flow(
        "xss", "반사형 XSS 공격",
        "검색어에 스크립트를 넣어 보낸 요청이 패킷에 그대로 남습니다.",
        "GET /search?q=<script>alert(1)</script> HTTP/1.1",
        ["Host: shop.practice.test", "User-Agent: Mozilla/5.0"],
        None,
        "HTTP/1.1 200 OK", ["Content-Type: text/html; charset=utf-8"],
        "<div>검색어: <script>alert(1)</script></div>",
        "요청 줄의 q 값에 <script>가 보입니다. 응답 본문이 이 값을 그대로 담아 돌려주면(반사) "
        "브라우저에서 실행됩니다. 침입 탐지 장비는 이런 패턴을 찾습니다."),
    "sqli": _http_flow(
        "sqli", "SQL 인젝션 공격",
        "로그인 아이디에 SQL 조각을 넣은 요청이 패킷에 남습니다.",
        "POST /login HTTP/1.1",
        ["Host: shop.practice.test", "Content-Type: application/x-www-form-urlencoded",
         "Content-Length: 44"],
        "username=' OR '1'='1' --&password=x",
        "HTTP/1.1 200 OK", ["Content-Type: text/html; charset=utf-8"],
        "<p>환영합니다, admin 님</p>",
        "username 값에 ' OR '1'='1' -- 가 보입니다. 응답이 로그인 성공(admin)이면 "
        "인젝션이 통한 것입니다. 패킷만 봐도 공격 시도를 알 수 있습니다."),
}

PROTO_FILTERS = {"http": "HTTP", "tcp": "TCP"}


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
            low = flt.lower()
            proto = PROTO_FILTERS.get(low)
            if proto:
                pkts = [p for p in pkts if p.proto == proto]
            else:
                pkts = [p for p in pkts
                        if low in p.info.lower() or low in (p.body or "").lower()]
        selected = None
        sel = request.args.get("pkt")
        if sel and sel.isdigit():
            selected = next((p for p in cap["packets"] if p.no == int(sel)), None)
        show_follow = request.args.get("follow") == "1"
        return render_template("packets_view.html", cap=cap, packets=pkts,
                               selected=selected, flt=flt, show_follow=show_follow,
                               total=len(cap["packets"]))
