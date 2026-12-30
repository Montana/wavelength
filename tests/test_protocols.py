"""Further protocols, decrypting TLS with saved keys, HTTP/2 and the remote capture command."""
import datetime
import os
import random
import ssl
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import make_sample as ms  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from wavelength import capture, engine, http2, tls, tree, web  # noqa: E402
from wavelength.decode import dissect  # noqa: E402
from wavelength.filters import compile_filter  # noqa: E402

FAR = "203.0.113.1"


def smb(command, reply=0, status=0):
    body = b"\xfeSMB" + struct.pack("<HHIHHI", 64, 1, status, command, 1, reply) + bytes(44)
    return struct.pack(">I", len(body)) + body


NBNS = b"\0\1\1\x10\0\1\0\0\0\0\0\0\x20" + b"".join(bytes((65 + (c >> 4), 65 + (c & 15))) for c in b"PRINTER        \0") + b"\0\0\x20\0\1"
CASES = (("tcp", 25, b"MAIL FROM:<a@b.c>\r\n", "SMTP", "MAIL FROM:<a@b.c>"), ("tcp", 587, b"AUTH PLAIN AGEAc2VjcmV0\r\n", "SMTP", "AUTH PLAIN (hidden)"),
         ("tcp", 25, b"c2VjcmV0\r\n", "SMTP", "Mail or sign-in data, 10 bytes"), ("tcp", 110, b"PASS secret\r\n", "POP3", "PASS (hidden)"),
         ("tcp", 21, b"PASS secret\r\n", "FTP", "PASS (hidden)"), ("tcp", 21, b"USER ann\r\n", "FTP", "USER ann"),
         ("tcp", 21, b"230 Logged in\r\n", "FTP", "230 Logged in"), ("tcp", 143, b"a1 LOGIN ann secret\r\n", "IMAP", "a1 LOGIN ann (hidden)"),
         ("tcp", 143, b'a1 LOGIN "ann b" "secret"\r\n', "IMAP", 'a1 LOGIN "ann b" (hidden)'),
         ("tcp", 143, b"a2 SELECT Inbox\r\n", "IMAP", "a2 SELECT Inbox"), ("tcp", 23, b"\xff\xfb\x01", "Telnet", "Options"),
         ("tcp", 23, b"secret", "Telnet", "6 characters"), ("tcp", 445, smb(5), "SMB", "Open"),
         ("tcp", 445, smb(5, 1, 0xC0000034), "SMB", "Open reply, status 0xc0000034"), ("tcp", 445, b"\0\0\0\x40\xfdSMB" + bytes(60), "SMB", "Encrypted SMB 3 message"),
         ("tcp", 554, b"DESCRIBE rtsp://cam/1 RTSP/1.0\r\nCSeq: 2\r\n\r\n", "RTSP", "DESCRIBE rtsp://cam/1 RTSP/1.0"),
         ("tcp", 1883, b"\x30\x0d\0\x09home/lamphi", "MQTT", "Publish to home/lamp"), ("tcp", 1883, b"\x10\x0c\0\x04MQTT\4\2\0<\0\0", "MQTT", "Connect"),
         ("tcp", 3389, b"\3\0\0\x13" + bytes(15), "RDP", "Remote desktop, 19 bytes"), ("tcp", 389, bytes.fromhex("300c020101600702010304008000"), "LDAP", "Sign in"),
         ("udp", 161, bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500"), "SNMP", "Get, version 2c"),
         ("udp", 9999, b"\1\0\0\0" + bytes(144), "WireGuard", "Handshake start"), ("udp", 51820, b"\4\0\0\0" + bytes(28), "WireGuard", "Keepalive"),
         ("udp", 1194, b"\x38" + bytes(13), "OpenVPN", "Client reset"), ("udp", 500, bytes(range(1, 9)) + bytes(8) + b"\x21\x20\x22\x08" + bytes(8), "IKE", "Start, version 2"),
         ("udp", 4500, bytes(4) + bytes(range(1, 17)) + b"\x2e\x20\x23\x08" + bytes(8), "IKE", "Sign in, version 2"), ("udp", 4500, b"\xff", "IKE", "NAT keepalive"), ("udp", 69, b"\0\1boot.img\0octet\0", "TFTP", "Read request for boot.img"),
         ("udp", 514, b"<34>su: failed\n", "Syslog", "<34>su: failed"), ("udp", 1812, b"\1\7\0\x14" + bytes(16), "RADIUS", "Access request"),
         ("udp", 137, NBNS, "NetBIOS", "Query for PRINTER"))


class Protocols(unittest.TestCase):
    def frame(self, kind, port, data):
        return ms.tcp(ms.ME, 5000, FAR, port, 1, 1, 24, data) if kind == "tcp" else ms.udp(ms.ME, 5000, FAR, port, data)

    def test_each(self):
        for kind, port, data, proto, info in CASES:
            d = dissect(1, self.frame(kind, port, data))
            self.assertEqual((d.proto, d.info), (proto, info))
            e = engine.Engine()
            e.ingest(1, 1, d.b, len(d.b), False)
            self.assertTrue(tree.for_packet(e.packets[0]))
            self.assertTrue(compile_filter(proto.lower())(e.packets[0]))

    def test_found_by_comparing_with_wireshark(self):
        inner = self.frame("udp", 53000, b"x")[14:]
        head = self.frame("udp", 53000, b"x")[:12]
        for wrap in (b"\x88\x47" + bytes.fromhex("0001403f" "0002013f"), b"\x88\x64\x11\0\0\1" + struct.pack(">H", len(inner) + 2) + b"\0\x21", b"\x91\0\0\5\x08\0"):
            d = dissect(1, head + wrap + inner)
            self.assertEqual((d.dst, d.dport), (FAR, 53000))
        d = dissect(1, head + b"\x08\x06" + bytes.fromhex("0001000005060001") + bytes(22))
        self.assertEqual((d.proto, "malformed" in d.info), ("ARP", False))
        long = b"\xc0\0\0\0\1\x08" + bytes(60)
        for kind, port, data, proto in (("udp", 4433, long, "QUIC"), ("udp", 4433, b"\xc0\0\0\0\2" + bytes(60), "UDP"), ("udp", 123, b"\x16" + bytes(11), "NTP"),
                                        ("tcp", 9000, b"OPTIONS rtsp://a RTSP/1.0\r\n\r\n", "RTSP"), ("tcp", 9000, b"OPTIONS / HTTP/1.1\r\n\r\n", "HTTP"),
                                        ("udp", 547, b"\1abc", "DHCP"), ("udp", 138, b"\x11" + bytes(90), "NetBIOS")):
            self.assertEqual(dissect(1, self.frame(kind, port, data)).proto, proto, data[:9])

    def test_other_data_is_left_alone(self):
        for kind, port, data in (("tcp", 445, b"hello, this is not SMB"), ("udp", 9999, b"\1\0\0\0" + bytes(100)), ("tcp", 8080, b"PASS x"),
                                 ("tcp", 1883, b"\x00\x01"), ("udp", 161, b"zzzzzzzz"), ("tcp", 554, b"$\0\1\0binary")):
            self.assertIn(dissect(1, self.frame(kind, port, data)).proto, ("TCP", "UDP"), data)
        self.assertEqual(dissect(1, self.frame("tcp", 25, b"\x16\x03\x01\0\5hello")).proto, "TLS")  # After STARTTLS.

    def test_text_tree(self):
        e = engine.Engine()
        f = self.frame("tcp", 25, b"EHLO me\r\nMAIL FROM:<a>\r\n")
        e.ingest(1, 1, f, len(f), False)
        node = tree.for_packet(e.packets[0])[-1]
        self.assertEqual((node[0], node[1], node[4][0][:2]), ("SMTP", "EHLO me", ("Line 2", "MAIL FROM:<a>")))

    def test_damage(self):
        r = random.Random(4)
        for _ in range(20000):
            kind, port, data, _, _ = r.choice(CASES)
            b = bytearray(data[:r.randrange(1, len(data) + 1)])
            for _ in range(r.randrange(5)):
                b[r.randrange(len(b))] = r.randrange(256)
            d = dissect(1, self.frame(kind, port, bytes(b)))
            self.assertNotIn("malformed", d.info)


def certificate(folder):
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.datetime(2026, 1, 1)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1) \
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(9999)).sign(key, hashes.SHA256())
    path = os.path.join(folder, "c.pem")
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return path


class Tls(unittest.TestCase):
    """Real sessions made by OpenSSL, so nothing here depends on this project's own idea of TLS."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.log = os.path.join(d.name, "keys.txt")
        self.cert = certificate(d.name)

    def session(self, version, turns, cipher=None, groups=None):
        """Returns [[direction, bytes, missing]] as seen on the wire."""
        s, c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        s.load_cert_chain(self.cert)
        c.check_hostname, c.verify_mode, c.keylog_filename = False, ssl.CERT_NONE, self.log
        for x in (s, c):
            x.minimum_version = x.maximum_version = version
        if cipher:
            c.set_ciphers(cipher)
        if groups:
            s.set_ecdh_curve(groups)
        c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
        client, server, wire = c.wrap_bio(c_in, c_out), s.wrap_bio(s_in, s_out, server_side=True), []

        def move(way):
            data = (c_out if way == "out" else s_out).read()
            if data:
                wire.append([way, data, 0])
                (s_in if way == "out" else c_in).write(data)

        for _ in range(6):
            for end, way in ((client, "out"), (server, "in")):
                try:
                    end.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                move(way)
        for mine, data in turns:
            a, b, way = (client, server, "out") if mine else (server, client, "in")
            a.write(data)
            move(way)
            got = b""
            while len(got) < len(data):
                got += b.read(len(data))
            assert got == data
        return wire, client.cipher()[0]

    TURNS = [(True, b"question" * 10), (False, b"answer" * 9000), (True, b"thanks"), (False, b"bye")]
    WANT = [["out", TURNS[0][1], 0], ["in", TURNS[1][1], 0], ["out", b"thanks", 0], ["in", b"bye", 0]]

    def test_versions_and_ciphers(self):
        new, old = ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2
        used = set()
        for version, cipher, groups in ((new, None, None), (new, None, "secp384r1"), (old, "ECDHE-ECDSA-AES128-GCM-SHA256", None),
                                        (old, "ECDHE-ECDSA-AES256-GCM-SHA384", None), (old, "ECDHE-ECDSA-CHACHA20-POLY1305", None)):
            wire, name = self.session(version, self.TURNS, cipher, groups)
            used.add(name)
            self.assertEqual(tls.decrypt(wire, tls.KeyLog(self.log).load()), (self.WANT, ""), name)
            small = [[w, d[i:i + 7], 0] for w, d, _ in wire for i in range(0, len(d), 7)]  # Records split anywhere.
            self.assertEqual(tls.decrypt(small, tls.KeyLog(self.log).load())[0], self.WANT)
        self.assertEqual(len(used), 4)

    def test_what_cannot_be_read(self):
        wire, _ = self.session(ssl.TLSVersion.TLSv1_3, self.TURNS)
        keys = tls.KeyLog(self.log).load()
        self.assertIn("no keys", tls.decrypt(wire, {b"x": {}})[1])
        self.assertIn("start of this connection", tls.decrypt(wire[3:], keys)[1])
        wrong = {k: {label: bytes(len(v)) for label, v in x.items()} for k, x in keys.items()}
        got, problem = tls.decrypt(wire, wrong)
        self.assertEqual((got, "don't fit" in problem), ([], True))
        last = [*wire[:-1], [wire[-1][0], wire[-1][1], 40]]
        got, problem = tls.decrypt(last, keys)
        self.assertEqual((got, "not captured" in problem), (self.WANT[:-1], True))
        r = random.Random(6)
        for _ in range(300):
            bad = [[w, bytearray(d), 0] for w, d, _ in wire]
            for _ in range(3):
                d = r.choice(bad)[1]
                d[r.randrange(min(len(d), 300))] = r.randrange(256)
            tls.decrypt(bad, keys)

    def test_website(self):
        """An HTTP/2 page inside TLS, as packets, with keys from the log file."""
        page = b"<p>hello</p>" * 300
        ask = b"\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff"
        plain = lambda b: bytes([len(b)]) + b
        reply = b"\x88\x00" + plain(b"content-type") + plain(b"text/html")
        frame = lambda kind, flags, stream, body: struct.pack(">I", len(body))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + body
        turns = [(True, http2.PREFACE + frame(4, 0, 0, b"") + frame(1, 5, 1, ask)),
                 (False, frame(4, 0, 0, b"") + frame(1, 0, 1, reply[:5]) + frame(9, 4, 1, reply[5:]) + frame(0, 0, 1, page[:2000]) +
                  frame(0, 9, 1, b"\3" + page[2000:] + bytes(3)))]
        wire, _ = self.session(ssl.TLSVersion.TLSv1_3, turns)
        e, seq = engine.Engine(), {"out": 100, "in": 900}
        for way, data, _ in wire:
            a, b = ((ms.ME, 5000), (FAR, 443)) if way == "out" else ((FAR, 443), (ms.ME, 5000))
            for i in range(0, len(data), 1400):
                f = ms.tcp(*a, *b, seq[way], seq["in" if way == "out" else "out"], 24, data[i:i + 1400])
                e.ingest(1, 1, f, len(f), False)
                seq[way] += len(data[i:i + 1400])
        self.assertEqual(web.items(e.packets), [])
        (x,) = web.items(e.packets, tls.KeyLog(self.log).load())
        self.assertEqual((x.host, x.path, x.method, x.status, x.kind, x.data, x.complete), ("www.example.com", "/", "GET", "200", "text/html", page, True))


class Http2(unittest.TestCase):
    def test_headers_match_the_standard(self):  # RFC 7541, C.4 and C.6.
        h = http2.Hpack()
        for raw, last in (("828684418cf1e3c2e5f23a6ba0ab90f4ff", (":authority", "www.example.com")),
                          ("828684be5886a8eb10649cbf", ("cache-control", "no-cache")),
                          ("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf", ("custom-key", "custom-value"))):
            self.assertEqual(h.decode(bytes.fromhex(raw))[-1], last)
        self.assertEqual(h.size, 164)

    def test_damage(self):
        r = random.Random(8)
        for _ in range(3000):
            http2.messages(http2.PREFACE + b"".join(struct.pack(">I", 20)[1:] + bytes([r.choice((0, 1, 5, 9)), r.randrange(256), 0, 0, 0, 1]) +
                                                    r.randbytes(20) for _ in range(4)), True)


class Remote(unittest.TestCase):
    def test_command(self):
        got = capture.remote_command("me@far.example", "eth0", 2222, True)
        self.assertEqual(got[-3:], ["--", "me@far.example", "sudo -n tcpdump -i eth0 -U -n -s 0 -w - 'not tcp port 22 and not tcp port 2222'"])
        for host, iface in (("-oProxyCommand=x", "en0"), ("a b", "en0"), ("a;b", "en0"), ("a@-x", "en0"), ("far", "en0;reboot"), ("far", "-w"),
                            ("far", ""), ("", "en0"), ("far\n", "en0\nx"), ("far", "$(x)")):
            with self.assertRaises(capture.CaptureError, msg=(host, iface)):
                capture.remote_command(host, iface)


if __name__ == "__main__":
    unittest.main()
