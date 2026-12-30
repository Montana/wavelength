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
be = lambda *x: struct.pack(">%dI" % len(x), *x)
CASES += (("tcp", 5432, be(16, 196608) + b"user\0a\0\0", "PostgreSQL", "Connect"), ("tcp", 5432, b"Q" + be(30) + b"select 'secret' from t\0", "PostgreSQL", "Query: SELECT"),
          ("tcp", 5432, b"p" + be(11) + b"secret\0", "PostgreSQL", "Password (hidden)"), ("tcp", 5432, be(8, 80877103), "PostgreSQL", "Ask for TLS"),
          ("tcp", 3306, b"\x16\0\0\0\x03INSERT INTO t VALUES(1", "MySQL", "Query: INSERT"), ("tcp", 3306, b"\x0a\0\0\0\x0a8.4.0\0abc", "MySQL", "Server version 8.4.0"),
          ("tcp", 6379, b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n", "Redis", "Command AUTH"), ("tcp", 6379, b"-ERR secret\r\n", "Redis", "Error reply"),
          ("tcp", 27017, struct.pack("<iiii", 52, 1, 0, 2013) + bytes(5) + b"\x20\0\0\0\x02find\0secret", "MongoDB", "Command find"),
          ("tcp", 1433, b"\x01\x01\0\x20" + bytes(28), "TDS", "Query"), ("tcp", 11211, b"get secret\r\n", "Memcached", "get"),
          ("tcp", 5672, b"AMQP\0\0\x09\x01", "AMQP", "Version 0.9.1"), ("tcp", 5672, b"\1\0\1\0\0\0\x04\0\x3c\0\x28\xce", "AMQP", "Publish"),
          ("tcp", 9092, be(14) + b"\0\x03\0\x01\0\0\0\5\0\4test", "Kafka", "Metadata request"), ("tcp", 4222, b"PUB secret 5\r\nhello\r\n", "NATS", "PUB"),
          ("tcp", 6667, b":ann!a@b PRIVMSG #x :secret\r\n", "IRC", "PRIVMSG"), ("tcp", 5222, b"<message to='a@b'><body>secret", "XMPP", "Message"),
          ("tcp", 1521, b"\0\x0c\0\0\1\0\0\0abcd", "Oracle", "Connect"), ("tcp", 9042, b"\4\0\0\1\7" + be(4) + b"abcd", "Cassandra", "Query"),
          ("tcp", 548, b"\0\4\0\1" + bytes(12), "AFP", "Open session"), ("tcp", 2049, be(0x80000028, 1, 0, 2, 100003, 3, 6, 0, 0, 0, 0), "NFS", "NFS version 3, Read"),
          ("udp", 111, be(1, 0, 2, 100000, 2, 3, 0, 0, 0, 0), "RPC", "Port list version 2, call 3"), ("tcp", 3260, b"\x43" + bytes(47), "iSCSI", "Sign in"),
          ("tcp", 5900, b"RFB 003.889\n", "VNC", "RFB 003.889"), ("tcp", 5907, b"RFB 003.008\n", "VNC", "RFB 003.008"), ("tcp", 5900, b"\4\1\0\0\0\0\0s", "VNC", "Screen sharing, 8 bytes"),
          ("tcp", 88, be(4) + b"\x6a\x81\0\0", "Kerberos", "Sign-in request"), ("udp", 88, b"\x7e\x40\0\0", "Kerberos", "Error"),
          ("tcp", 515, b"\2queue\n", "LPD", "Receive a job"), ("tcp", 9100, b"%!PS-Adobe", "JetDirect", "Print data, 10 bytes"), ("tcp", 873, b"@RSYNCD: 31.0\n", "rsync", "@RSYNCD: 31.0"),
          ("tcp", 9418, b"0020git-upload-pack /a.git\0host=b\0", "Git", "git-upload-pack /a.git"), ("tcp", 1080, b"\5\1\0", "SOCKS", "Version 5, sign-in method"),
          ("tcp", 1723, b"\0\x9c\0\1\x1a\x2b\x3c\x4d\0\1\0\0", "PPTP", "Control message 1"), ("tcp", 179, b"\xff" * 16 + b"\0\x13\4", "BGP", "Keepalive"),
          ("tcp", 502, b"\0\1\0\0\0\6\1\3\0\0\0\2", "Modbus", "Read holding registers"), ("tcp", 49155, b"\5\0\x0b\3\x10\0\0\0\x18\0\0\0" + bytes(12), "DCERPC", "Connect"),
          ("tcp", 9999, b"\x13BitTorrent protocol" + bytes(48), "BitTorrent", "Handshake"), ("udp", 9999, b"d1:ad2:id2:abe1:q4:ping1:t2:aa1:y1:qe", "BitTorrent", "Search for peers, question"),
          ("udp", 5351, b"\0\0", "NATPMP", "Ask for public address"), ("udp", 5351, b"\2\x81" + bytes(58), "NATPMP", "Open a port reply"),
          ("udp", 3702, b"<a>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a>", "WSD", "Probe"), ("udp", 5683, b"\x40\1\0\1\xb4test", "CoAP", "GET"),
          ("udp", 5683, b"\x60\x45\0\1", "CoAP", "Reply 2.05"), ("udp", 50000, b"\x16\xfe\xff" + bytes(8) + b"\0\4\1\0\0\0", "DTLS", "Client hello"),
          ("udp", 50000, b"\x17\xfe\xfd\0\1" + bytes(6) + b"\0\4abcd", "DTLS", "Application data"), ("udp", 1701, b"\xc8\2" + bytes(10), "L2TP", "Control"),
          ("udp", 4789, b"\x08\0\0\0\0\0\x2a\0" + bytes(30), "VXLAN", "Network 42"), ("udp", 520, b"\2\2\0\0" + bytes(20), "RIP", "Routes"),
          ("udp", 47808, b"\x81\x0b\0\6ab", "BACnet", "Broadcast"), ("udp", 2055, b"\0\5\0\3" + bytes(40), "NetFlow", "Version 5, 3 records"),
          ("udp", 6343, b"\0\0\0\5" + bytes(30), "sFlow", "Version 5"), ("udp", 9, b"\xff" * 6 + bytes(range(6)) * 16, "WOL", "Wake 00:01:02:03:04:05"),
          ("udp", 1985, b"\0\0\x10\3" + bytes(16), "HSRP", "Hello"), ("udp", 319, b"\0\2" + bytes(42), "PTP", "Sync"))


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

    def test_new_ones_need_the_right_contents(self):
        """Random data and cut packets on the known ports must neither fail nor show what they hold."""
        from wavelength import protocols
        r = random.Random(3)
        for kind, port, data, proto, info in CASES:
            for n in range(len(data)):
                self.assertNotIn("malformed", dissect(1, self.frame(kind, port, data[:n])).info)
            self.assertNotIn("secret", dissect(1, self.frame(kind, port, data)).info)
        wrong = 0
        for kind, table in (("tcp", protocols.TCP), ("udp", protocols.UDP)):
            for _ in range(20_000):
                self.assertNotIn("malformed", (d := dissect(1, self.frame(kind, r.choice(list(table)), r.randbytes(r.randrange(1, 90))))).info)
                d = dissect(1, self.frame(kind, 40_000 + r.randrange(9000), r.randbytes(60)))
                wrong += d.proto not in ("TCP", "UDP")
        self.assertLess(wrong, 5)  # Any port: random contents are almost never taken for something.

    def test_below_tcp_and_udp(self):
        def ip(proto, body):
            return bytes.fromhex("020000000001 020000000020 0800 4500") + struct.pack(">H", 20 + len(body)) + bytes(5) + bytes([proto]) + bytes(2) + bytes(
                (192, 168, 1, 20, 203, 0, 113, 1)) + body
        inner = self.frame("udp", 53000, b"x")[14:]
        for data, proto, info in ((ip(2, b"\x16" + bytes(7)), "IGMP", "Join"), (ip(89, b"\2\1" + bytes(22)), "OSPF", "Hello"), (ip(112, b"\x31\5\x64\1" + bytes(8)), "VRRP", "Router 5, priority 100"),
                                  (bytes(12) + b"\0\x26\x42\x42\3" + bytes(43), "STP", "Bridge settings"), (ip(47, b"\0\0\x08\0" + inner), "UDP", "1 bytes"),
                                  (ip(47, b"\x20\0\x08\0" + bytes(4) + inner), "UDP", "1 bytes"), (ip(4, inner), "UDP", "1 bytes"), (ip(47, b"\0\0\x88\x0b"), "GRE", "IP protocol 47")):
            d = dissect(1, data)
            self.assertEqual((d.proto, d.info), (proto, info))
        deep = b""
        for _ in range(200):
            deep = ip(47, b"\0\0\x08\0" + deep)[14:]
        self.assertTrue(dissect(1, bytes(12) + b"\x08\0" + deep).protos)  # Tunnels in tunnels end somewhere.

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
