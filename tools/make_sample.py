"""Writes samples/sample.pcap: invented traffic for trying Wavelength without capturing anything."""
import math
import os
import random
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wavelength.audio import TABLES  # noqa: E402
from wavelength.capfile import Writer  # noqa: E402

ME, GW = "192.168.1.20", "192.168.1.1"
MM, GM = bytes.fromhex("020000000020"), bytes.fromhex("020000000001")
R = random.Random(7)


def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip(src, dst, proto, body):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), R.randrange(65536), 0x4000, 64, proto, 0, a, b)
    h = h[:10] + struct.pack(">H", csum(h)) + h[12:]
    if proto in (6, 17):
        at = 16 if proto == 6 else 6
        ck = csum(a + b + struct.pack(">BBH", 0, proto, len(body)) + body)
        body = body[:at] + struct.pack(">H", ck) + body[at + 2:]
    macs = GM + MM if src == ME else MM + GM
    return macs + b"\x08\x00" + h + body


def tcp(src, sp, dst, dp, seq, ack, flags, data=b"", opts=b""):
    return ip(src, dst, 6, struct.pack(">HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
              (5 + len(opts) // 4) << 4, flags, 65535, 0, 0) + opts + data)


def udp(src, sp, dst, dp, data):
    return ip(src, dst, 17, struct.pack(">HHHH", sp, dp, 8 + len(data), 0) + data)


def qname(n):
    return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"


def dns(name, addr=None):
    tid = R.randrange(65536)
    q = qname(name) + struct.pack(">HH", 1, 1)
    ask = struct.pack(">HHHHHH", tid, 0x100, 1, 0, 0, 0) + q
    if addr:
        ans = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0) + q + b"\xc0\x0c" + \
            struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(addr)
    else:
        ans = struct.pack(">HHHHHH", tid, 0x8183, 1, 0, 0, 0) + q
    return ask, ans


def client_hello(name):
    n = name.encode()
    sni = struct.pack(">HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    alpn = struct.pack(">HHH", 16, 5, 3) + b"\x02h2"
    vers = struct.pack(">HHB", 43, 5, 4) + b"\x03\x04\x03\x03"
    ext = sni + alpn + vers
    body = b"\x03\x03" + R.randbytes(32) + b"\0" + struct.pack(">H", 6) + b"\x13\x01\x13\x02\x13\x03" + \
        b"\x01\0" + struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def rec(kind, data):
    return bytes([kind, 3, 3]) + struct.pack(">H", len(data)) + data


def sip(first, cseq, body=b"", extra=()):
    lines = [first, "Via: SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bKsample", "Max-Forwards: 70",
             'From: "Front desk" <sip:desk@example.com>;tag=a1', 'To: "Workshop" <sip:workshop@example.com>;tag=b2',
             "Call-ID: sample-call-1@example.com", "CSeq: " + cseq, *extra]
    if body:
        lines.append("Content-Type: application/sdp")
    return ("\r\n".join(lines) + "\r\nContent-Length: %d\r\n\r\n" % len(body)).encode() + body


def sdp(addr, port):
    return ("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n" % (addr, addr, port)).encode()


def tone(hz, at):
    """160 samples of a quiet beep that is on for half of each second."""
    want = [round(5000 * math.sin(2 * math.pi * hz * i / 8000)) if i % 8000 < 4000 else 0 for i in range(at, at + 160)]
    return bytes(min(range(256), key=lambda b: abs(TABLES["PCMU"][b] - v)) for v in want)


def rtp(seq, stamp, ssrc, mark=False, data=b"\xff" * 160):
    return struct.pack(">BBHII", 0x80, 0x80 if mark else 0, seq & 0xFFFF, stamp & 0xFFFFFFFF, ssrc) + data


def call(add, t):
    """A call with an even stream sent and an uneven one, with gaps, received."""
    phone, r = "198.51.100.60", random.Random(11)
    send = lambda at, data: add(at, udp(ME, 5060, phone, 5060, data))
    get = lambda at, data: add(at, udp(phone, 5060, ME, 5060, data))
    send(t, sip("INVITE sip:workshop@example.com SIP/2.0", "1 INVITE", sdp(ME, 40000)))
    get(t + .03, sip("SIP/2.0 100 Trying", "1 INVITE"))
    get(t + .2, sip("SIP/2.0 180 Ringing", "1 INVITE"))
    get(t + 1.5, sip("SIP/2.0 200 OK", "1 INVITE", sdp(phone, 30000)))
    send(t + 1.52, sip("ACK sip:workshop@example.com SIP/2.0", "1 ACK"))
    for k in range(400):
        at = t + 1.6 + k * .02
        add(at, udp(ME, 40000, phone, 30000, rtp(65400 + k, 160 * k, 0x1111, not k, tone(440, 160 * k))))
        if k % 40 != 17:
            add(at + .025 + r.random() * .012, udp(phone, 30000, ME, 40000, rtp(700 + k, 5000 + 160 * k, 0x2222, not k, tone(660, 160 * k))))
    send(t + 9.7, sip("BYE sip:workshop@example.com SIP/2.0", "2 BYE"))
    get(t + 9.73, sip("SIP/2.0 200 OK", "2 BYE"))


def main():
    pk = []
    add = lambda t, b: pk.append((1767200000 + t, b))

    def talk(t, host, port, sp, parts, reset=False):
        cs, ss = R.randrange(1 << 32), R.randrange(1 << 32)
        opts = b"\x02\x04\x05\xb4\x01\x03\x03\x06\x04\x02\0\0"
        add(t, tcp(ME, sp, host, port, cs, 0, 2, opts=opts))
        add(t + .02, tcp(host, port, ME, sp, ss, cs + 1, 18, opts=opts))
        cs, ss, t = cs + 1, ss + 1, t + .021
        add(t, tcp(ME, sp, host, port, cs, ss, 16))
        for out, data, pause in parts:
            t += pause
            for i in range(0, len(data), 1448):
                seg = data[i:i + 1448]
                t += .0012
                if out:
                    add(t, tcp(ME, sp, host, port, cs, ss, 24, seg))
                    cs += len(seg)
                else:
                    add(t, tcp(host, port, ME, sp, ss, cs, 24, seg))
                    ss += len(seg)
            add(t + .001, tcp(host, port, ME, sp, ss, cs, 16) if out else tcp(ME, sp, host, port, cs, ss, 16))
        if reset:
            add(t + .1, tcp(host, port, ME, sp, ss, cs, 4))
        else:
            add(t + .1, tcp(ME, sp, host, port, cs, ss, 17))
            add(t + .12, tcp(host, port, ME, sp, ss, cs + 1, 17))
            add(t + .121, tcp(ME, sp, host, port, cs + 1, ss + 1, 16))

    add(0, b"\xff" * 6 + MM + bytes.fromhex("08060001080006040001") + MM + socket.inet_aton(ME) + b"\0" * 6 + socket.inet_aton(GW))
    add(.002, MM + GM + bytes.fromhex("08060001080006040002") + GM + socket.inet_aton(GW) + MM + socket.inet_aton(ME))
    sites = [("www.example.com", "203.0.113.10"), ("files.example.net", "203.0.113.44"),
             ("mail.example.org", "198.51.100.25"), ("video.example.net", "198.51.100.80")]
    for k in range(16):
        name, addr = sites[k % 4]
        t = .4 + k * 3.6 + R.random()
        ask, ans = dns(name, addr)
        add(t, udp(ME, 50000 + k, GW, 53, ask))
        add(t + .015, udp(GW, 53, ME, 50000 + k, ans))
        big = R.choice([4000, 30000, 90000, 260000]) if k % 4 != 3 else 380000
        up = 60000 if k % 5 == 2 else 700
        talk(t + .03, addr, 443, 51000 + k, [
            (True, client_hello(name), .001),
            (False, rec(22, b"\x02\0\0\x5a" + R.randbytes(90)) + rec(23, R.randbytes(2600)), .02),
            (True, rec(23, R.randbytes(up)), .01), (False, rec(23, R.randbytes(min(big, 65000))), .05)] +
            [(False, rec(23, R.randbytes(16000)), .12) for _ in range(big // 65000 * 4)])
    page = b"<!doctype html>\n<title>Printer status</title>\n<p>Toner: 62%</p>\n<p>Tray 2 is empty.</p>\n"
    talk(9.3, "203.0.113.90", 80, 52001, [
        (True, b"GET /status HTTP/1.1\r\nHost: printer.example.com\r\nUser-Agent: sample/1.0\r\nAccept: */*\r\n\r\n", .001),
        (False, b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(page) + page, .03)])
    talk(33, "203.0.113.7", 22, 52002, [(False, b"SSH-2.0-OpenSSH_9.8\r\n", .02), (True, b"SSH-2.0-OpenSSH_9.8\r\n", .01)], True)
    ask, ans = dns("old-server.example.com")
    add(20, udp(ME, 50100, GW, 53, ask))
    add(20.02, udp(GW, 53, ME, 50100, ans))
    for k in range(5):
        for kind, a, b, dt in ((8, ME, "203.0.113.10", 0), (0, "203.0.113.10", ME, .018)):
            m = struct.pack(">BBHHH", kind, 0, 0, 77, k) + bytes(range(48))
            add(25 + k + dt, ip(a, b, 1, m[:2] + struct.pack(">H", csum(m)) + m[4:]))
    add(41, udp(ME, 123, "198.51.100.123", 123, b"\x23" + b"\0" * 47))
    add(41.03, udp("198.51.100.123", 123, ME, 123, b"\x24\x02" + b"\0" * 38 + struct.pack(">II", 1767200041 + 2208988800, 0)))
    call(add, 46)
    folder = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "sample.pcap"), "wb") as f:
        w = Writer(f, 1)
        for t, b in sorted(pk, key=lambda x: x[0]):
            w.write(t, 1, b, len(b))
    print(len(pk), "packets written")


if __name__ == "__main__":
    main()
