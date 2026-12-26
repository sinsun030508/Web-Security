"""연습용 HTTP/3 캡처(lab/captures/sample-http3.pcapng)를 만든다. pip install aioquic 이 필요하다.

네트워크로는 아무것도 보내지 않는다. 진짜 QUIC 프로그램 둘을 메모리에서 잇고, 오간 바이트에 가짜 주소를 붙인다.
인증서와 키는 그때그때 만들어 버리고, 캡처를 풀 연결 키만 파일 안에 넣는다.
"""

import datetime
import io
import ssl
import struct
from pathlib import Path

from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ProtocolNegotiated
from aioquic.quic.packet import pull_quic_header
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

OUT = Path(__file__).parent.parent / "lab" / "captures" / "sample-http3.pcapng"
USER, SERVER, OTHER = "10.0.0.5", "10.0.0.20", "10.0.0.66"
HOST = "shop.example"
KEY = ec.generate_private_key(ec.SECP256R1())
LOG = io.StringIO()
packets = []  # (시각, IP 패킷)


def certificate():
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(KEY.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(9)).sign(KEY, hashes.SHA256()))


CERT = certificate()
tickets, stored = [], {}


def record(ts, src, sport, dst, dport, data):
    def ip(text):
        return bytes(map(int, text.split(".")))
    segment = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    packets.append((ts, struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0, 64, 17, 0, ip(src), ip(dst)) + segment))


def new_server(first):
    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"], certificate=CERT, private_key=KEY)
    number = pull_quic_header(Buffer(data=first), host_cid_length=8).destination_cid
    # 같은 표를 몇 번이든 받아 주는 것이 이 서버의 실수다
    return QuicConnection(configuration=config, original_destination_connection_id=number, session_ticket_fetcher=stored.get,
                          session_ticket_handler=lambda ticket: stored.__setitem__(ticket.ticket, ticket))


def answer(server, events, state):
    for event in events:
        if isinstance(event, ProtocolNegotiated):
            state["h3"] = H3Connection(server)
        for part in state["h3"].handle_event(event) if "h3" in state else ():
            if isinstance(part, HeadersReceived):
                state[part.stream_id] = dict(part.headers)[b":path"]
            if getattr(part, "stream_ended", False):
                path, extra, body = state[part.stream_id], [], b"<h1>ok</h1>"
                if path == b"/login":
                    extra, body = [(b"set-cookie", b"session=made-up-7f3a91c2d4; Path=/")], b"<h1>hello dana</h1>"
                if b"UNION" in path:
                    body = b"<ul><li>beans</li><li>admin</li><li>dana</li></ul>"
                if path == b"/order":
                    body = b"<h1>order received</h1>"
                state["h3"].send_headers(part.stream_id, [(b":status", b"200"), (b"content-type", b"text/html; charset=utf-8"), (b"server", b"example"), *extra])
                state["h3"].send_data(part.stream_id, body, end_stream=True)


def events_of(connection):
    while event := connection.next_event():
        yield event


def talk(began, sport, asks, ticket=None):
    """asks: (몇 초 뒤, 메서드, 주소, 본문)"""
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=HOST, secrets_log_file=LOG, verify_mode=ssl.CERT_NONE, session_ticket=ticket)
    client = QuicConnection(configuration=config, session_ticket_handler=tickets.append)
    client.connect((SERVER, 443), began)
    http, server, state, sent, heard = H3Connection(client), None, {}, [], False
    for wait, method, path, body in asks:
        now = began + wait
        if wait or ticket:
            number = client.get_next_available_stream_id()
            http.send_headers(number, [(b":method", method), (b":scheme", b"https"), (b":authority", HOST.encode()), (b":path", path),
                                       (b"user-agent", b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Example/1.0"),
                                       *([(b"content-type", b"application/x-www-form-urlencoded")] if body else [])], end_stream=not body)
            if body:
                http.send_data(number, body, end_stream=True)
        moved = True
        while moved:
            moved = False
            for data, _to in client.datagrams_to_send(now):
                moved = True
                if not heard:  # 서버의 답이 오기 전에 보낸 것만
                    sent.append(data)
                record(now, USER, sport, SERVER, 443, data)
                server = server or new_server(data)
                server.receive_datagram(data, (USER, sport), now + 0.01)
            now += 0.011
            answer(server, events_of(server), state)
            for data, _to in server.datagrams_to_send(now):
                moved = heard = True
                record(now, SERVER, 443, USER, sport, data)
                client.receive_datagram(data, (SERVER, 443), now + 0.01)
            now += 0.011
            for event in events_of(client):
                http.handle_event(event)
    return sent


def replay(began, sport, sent):
    """엿들은 첫 패킷들을 다른 컴퓨터에서 그대로 다시 보낸다."""
    server, state = new_server(sent[0]), {}
    for data in sent:
        record(began, OTHER, sport, SERVER, 443, data)
        server.receive_datagram(data, (OTHER, sport), began)
        began += 0.0005
    answer(server, events_of(server), state)
    for data, _to in server.datagrams_to_send(began + 0.01):
        record(began + 0.01, SERVER, 443, OTHER, sport, data)


def block(kind, body):
    body += b"\0" * (-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


def main():
    start = datetime.datetime(2028, 6, 1, 1, 0, tzinfo=datetime.timezone.utc).timestamp()
    talk(start, 52011, [(0, b"", b"", b""), (0.4, b"GET", b"/", b""), (5.0, b"POST", b"/login", b"id=dana&password=made-up-pass-1"),
                        (9.0, b"GET", b"/search?q=beans%27%20UNION%20SELECT%20name%20FROM%20users--", b"")])
    first = talk(start + 60, 52012, [(0, b"POST", b"/order", b"item=7&count=1")], tickets[-1])
    replay(start + 63, 40100, first)
    log = LOG.getvalue().encode()
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 101, 0, 0))
    out += block(10, struct.pack("<II", 0x544C534B, len(log)) + log)
    for ts, raw in packets:
        micro = round(ts * 1e6)
        out += block(6, struct.pack("<IIIII", 0, micro >> 32, micro & 0xFFFFFFFF, len(raw), len(raw)) + raw)
    OUT.write_bytes(out)
    print(OUT, len(out), "바이트,", len(packets), "패킷")


if __name__ == "__main__":
    main()
