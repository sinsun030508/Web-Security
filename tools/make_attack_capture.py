"""자동 분석 연습용 공격 캡처를 만든다. 실제 네트워크를 건드리지 않고 가짜 패킷을 조립한다.

실행: python tools/make_attack_capture.py → lab/captures/sample-attack.pcap
"""

import base64
from pathlib import Path
from urllib.parse import urlencode

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

ATTACKER, VICTIM, SERVER, ROUTER = "10.0.0.66", "10.0.0.5", "10.0.0.20", "10.0.0.1"
MACS = {ip: f"02:00:00:00:00:{ip.rsplit('.', 1)[1]:0>2}" for ip in (ATTACKER, VICTIM, SERVER, ROUTER)}
HOST = "shop.example.test"


class Builder:
    def __init__(self):
        self.packets, self.clock, self.port = [], 1_700_000_000.0, 50000

    def add(self, src, dst, layer):
        packet = Ether(src=MACS[src], dst=MACS[dst]) / IP(src=src, dst=dst) / layer
        self.stamp(packet)

    def stamp(self, packet):
        self.clock += 0.05
        packet.time = self.clock
        self.packets.append(packet)

    def http(self, client, method, path, form=None, headers=(), status="200 OK", split=False,
             answer="ok"):
        """연결 → 요청 → 응답 → 종료. split이면 요청을 두 패킷에 나눠 담는다."""
        self.port += 1
        port, cseq, sseq = self.port, 1000, 9000

        def up(flags, seq, ack, data=b""):
            tcp = TCP(sport=port, dport=80, flags=flags, seq=seq, ack=ack)
            self.add(client, SERVER, tcp / Raw(data) if data else tcp)

        def down(flags, seq, ack, data=b""):
            tcp = TCP(sport=80, dport=port, flags=flags, seq=seq, ack=ack)
            self.add(SERVER, client, tcp / Raw(data) if data else tcp)

        body = urlencode(form).encode() if form else b""
        lines = [f"{method} {path} HTTP/1.1", f"Host: {HOST}", *headers]
        if form:
            lines += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}"]
        data = "\r\n".join(lines).encode() + b"\r\n\r\n" + body
        content = answer.encode()
        reply = (f"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n"
                 f"Content-Length: {len(content)}\r\n\r\n").encode() + content
        up("S", cseq, 0)
        down("SA", sseq, cseq + 1)
        up("A", cseq + 1, sseq + 1)
        middle = len(data) // 2 if split else len(data)
        up("PA", cseq + 1, sseq + 1, data[:middle])
        if split:
            up("PA", cseq + 1 + middle, sseq + 1, data[middle:])
        down("PA", sseq + 1, cseq + 1 + len(data), reply)
        up("FA", cseq + 1 + len(data), sseq + 1 + len(reply))
        down("FA", sseq + 1 + len(reply), cseq + 2 + len(data))
        up("A", cseq + 2 + len(data), sseq + 2 + len(reply))

    def arp(self, ip, mac):
        self.stamp(Ether(src=mac, dst=MACS[VICTIM])
                   / ARP(op=2, hwsrc=mac, psrc=ip, hwdst=MACS[VICTIM], pdst=VICTIM))


def build():
    b = Builder()
    b.add(VICTIM, ROUTER, UDP(sport=51000, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname=HOST)))
    # 평범한 사용자: HTTP라서 비밀번호와 쿠키가 보인다
    b.http(VICTIM, "GET", "/")
    b.http(VICTIM, "POST", "/login", {"username": "alice", "password": "practice-pass-1"},
           status="302 Found", split=True)
    b.http(VICTIM, "GET", "/mypage", headers=["Cookie: session=practice-session-id"])
    basic = base64.b64encode(b"manager:practice-pass-2").decode()
    b.http(VICTIM, "GET", "/admin", headers=[f"Authorization: Basic {basic}"])
    # 공유기 IP를 공격자가 자기 것이라고 속인다
    b.arp(ROUTER, MACS[ROUTER])
    b.arp(ROUTER, MACS[ATTACKER])
    # 공격자: 켜진 컴퓨터 훑기 → 포트 스캔 → 비밀번호 대입 → 공격 문자열
    for last in range(10, 26):
        b.stamp(Ether(src=MACS[ATTACKER], dst=MACS[ROUTER]) / IP(src=ATTACKER, dst=f"10.0.0.{last}") / ICMP())
    for port in (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 8080):
        b.add(ATTACKER, SERVER, TCP(sport=40000, dport=port, flags="S", seq=1))
        flags = "SA" if port in (22, 80) else "RA"
        b.add(SERVER, ATTACKER, TCP(sport=port, dport=40000, flags=flags, seq=1, ack=2))
    for number, word in enumerate(("123456", "password", "qwerty", "admin123", "letmein", "practice-pass-3")):
        b.http(ATTACKER, "POST", "/login", {"username": "admin", "password": word},
               status="302 Found" if number == 5 else "401 Unauthorized")
    b.http(ATTACKER, "POST", "/login", {"username": "admin' --", "password": "x"}, status="302 Found")
    script = "<script>alert(1)</script>"
    b.http(ATTACKER, "GET", "/search?" + urlencode({"q": script}), answer=f"<p>검색어: {script}</p>")
    b.http(ATTACKER, "GET", "/files?" + urlencode({"name": "../../etc/passwd"}),
           answer="root:x:0:0:root:/root:/bin/sh\npractice:x:1000:1000::/home/practice:/bin/sh\n")
    b.http(ATTACKER, "GET", "/ping?" + urlencode({"host": "127.0.0.1; whoami"}),
           status="400 Bad Request", answer="올바른 주소가 아닙니다.")

    out = Path(__file__).resolve().parent.parent / "lab" / "captures" / "sample-attack.pcap"
    wrpcap(str(out), b.packets)
    print(f"{len(b.packets)} packets -> {out}")


if __name__ == "__main__":
    build()
