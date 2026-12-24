"""연습용 캡처 파일을 만든다. 실제 네트워크를 건드리지 않고 가짜 패킷을 조립한다.

HTTP 로그인(비밀번호가 그대로 보임)과 DNS 조회를 담는다. 결과: lab/captures/sample-login.pcap
실행: python tools/make_sample_capture.py
"""

from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap

CLIENT = "10.0.0.5"
SERVER = "10.0.0.20"
DNS_SERVER = "10.0.0.1"
CLIENT_MAC = "02:00:00:00:00:05"
SERVER_MAC = "02:00:00:00:00:20"
GW_MAC = "02:00:00:00:00:01"
SPORT = 50512
CSEQ, SSEQ = 1000, 5000


def build():
    packets = []

    packets.append(
        Ether(src=CLIENT_MAC, dst=GW_MAC) / IP(src=CLIENT, dst=DNS_SERVER)
        / UDP(sport=51000, dport=53)
        / DNS(id=0x1A2B, rd=1, qd=DNSQR(qname="shop.example.test"))
    )
    packets.append(
        Ether(src=GW_MAC, dst=CLIENT_MAC) / IP(src=DNS_SERVER, dst=CLIENT)
        / UDP(sport=53, dport=51000)
        / DNS(id=0x1A2B, qr=1, aa=1, rd=1, ra=1,
              qd=DNSQR(qname="shop.example.test"),
              an=DNSRR(rrname="shop.example.test", ttl=60, rdata=SERVER))
    )

    def c2s(flags, seq, ack, payload=b""):
        pkt = Ether(src=CLIENT_MAC, dst=GW_MAC) / IP(src=CLIENT, dst=SERVER) / TCP(
            sport=SPORT, dport=80, flags=flags, seq=seq, ack=ack)
        return pkt / Raw(payload) if payload else pkt

    def s2c(flags, seq, ack, payload=b""):
        pkt = Ether(src=GW_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT) / TCP(
            sport=80, dport=SPORT, flags=flags, seq=seq, ack=ack)
        return pkt / Raw(payload) if payload else pkt

    packets.append(c2s("S", CSEQ, 0))
    packets.append(s2c("SA", SSEQ, CSEQ + 1))
    packets.append(c2s("A", CSEQ + 1, SSEQ + 1))

    body = b"username=alice&password=alice-pass"
    request = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: shop.example.test\r\n"
        b"User-Agent: PracticeBrowser/1.0\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n" + body
    )
    cseq = CSEQ + 1
    packets.append(c2s("PA", cseq, SSEQ + 1, request))
    sack = cseq + len(request)
    packets.append(s2c("A", SSEQ + 1, sack))

    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Set-Cookie: session=practice-session-id\r\n"
        b"Content-Length: 24\r\n"
        b"\r\n"
        b"<h1>alice\xeb\x8b\x98 \xed\x99\x98\xec\x98\x81</h1>"
    )
    packets.append(s2c("PA", SSEQ + 1, sack, response))
    packets.append(c2s("A", sack, SSEQ + 1 + len(response)))

    packets.append(c2s("FA", sack, SSEQ + 1 + len(response)))
    packets.append(s2c("FA", SSEQ + 1 + len(response), sack + 1))
    packets.append(c2s("A", sack + 1, SSEQ + 2 + len(response)))

    for i, pkt in enumerate(packets):
        pkt.time = 1_700_000_000 + i

    out = Path(__file__).resolve().parent.parent / "lab" / "captures" / "sample-login.pcap"
    out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out), packets)
    print(f"{len(packets)} packets -> {out}")


if __name__ == "__main__":
    build()
