import io
import os
import random
import struct
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import make_sample as ms  # noqa: E402
from wavelength import capfile, engine, rules  # noqa: E402
from wavelength.decode import dissect  # noqa: E402
from wavelength.filters import FilterError, compile_filter  # noqa: E402

SAMPLE = os.path.join(ROOT, "samples", "sample.pcap")


def records():
    with open(SAMPLE, "rb") as f:
        return list(capfile.read_packets(f))


class Base(unittest.TestCase):
    def setUp(self):
        self.e = engine.Engine()

    def load(self):
        for r in records():
            self.e.ingest(*r, False)

    def count(self, expr):
        fn = compile_filter(expr)
        return sum(1 for p in self.e.snapshot() if fn is None or fn(p))


class Files(unittest.TestCase):
    def test_round_trip(self):
        recs = records()
        out = io.BytesIO()
        w = capfile.Writer(out, 1)
        for r in recs:
            self.assertTrue(w.write(*r))
        self.assertFalse(w.write(1, 0, b"", 0))
        out.seek(0)
        for a, b in zip(recs, capfile.read_packets(out), strict=True):
            self.assertAlmostEqual(a[0], b[0], places=5)
            self.assertEqual(a[1:], b[1:])

    def test_classic_pcap_both_byte_orders(self):
        for e in "<>":
            raw = struct.pack(e + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + \
                struct.pack(e + "IIII", 5, 500000, 3, 60) + b"abc"
            self.assertEqual(list(capfile.read_packets(io.BytesIO(raw))), [(5.5, 1, b"abc", 60)])
            self.assertEqual(list(capfile.read_packets(io.BytesIO(raw[:-1]))), [])

    def test_bad_files(self):
        for raw in (b"", b"hello world", b"\x0a\x0d\x0d\x0a" + b"\0" * 20):
            with self.assertRaises(capfile.CaptureFormatError):
                list(capfile.read_packets(io.BytesIO(raw)))


class Decode(unittest.TestCase):
    def test_client_hello(self):
        d = dissect(1, ms.tcp(ms.ME, 5000, "203.0.113.1", 443, 1, 1, 24, ms.client_hello("a.example")))
        self.assertEqual((d.proto, d.host, d.dport), ("TLS", "a.example", 443))

    def test_dns_answer(self):
        d = dissect(1, ms.udp(ms.GW, 53, ms.ME, 5000, ms.dns("a.example", "203.0.113.9")[1]))
        self.assertEqual(d.names, [("203.0.113.9", "a.example")])

    def test_dns_pointer_loop_ends(self):
        raw = struct.pack(">HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\xc0\x0c\0\1\0\1"
        self.assertEqual(dissect(1, ms.udp(ms.ME, 5000, ms.GW, 53, raw)).proto, "UDP")

    def test_damaged_packets_never_raise(self):
        r, recs = random.Random(1), records()
        for _ in range(60000):
            _, link, data, _ = r.choice(recs)
            b = bytearray(data[:r.randrange(len(data) + 1)])
            for _ in range(r.randrange(6)):
                if b:
                    b[r.randrange(min(len(b), 120))] = r.randrange(256)
            d = dissect(r.choice((link, 0, 12, 113, 276)), bytes(b))
            self.assertLessEqual(d.end, len(b))


class Capture(unittest.TestCase):
    def reading(self, room, blocks, stop=True, wait=0.0):
        """What the reader process sends for these reads: ([(lost so far, bytes)], last size, last number)."""
        import socket
        import subprocess
        from wavelength import reader
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        child = subprocess.Popen([sys.executable, "-I", reader.__file__, str(b.fileno()), "65536", str(room)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 pass_fds=(b.fileno(),))
        with a, b, child:
            for x in blocks:
                while True:
                    try:
                        a.send(x)
                        break
                    except OSError:  # Full. The reader needs a moment.
                        time.sleep(.001)
            time.sleep(wait)
            child.stdin.close()
            out = []
            while True:
                size, n = reader.HEAD.unpack(child.stdout.read(reader.HEAD.size))
                if size >= reader.END:
                    return out, size - reader.END, n
                out.append((n, child.stdout.read(size)))

    def test_reader_process(self):
        rec = struct.pack("<IIIIH", 5, 250000, 1000, 1000, 18) + bytes(1002)
        blocks = [struct.pack("<I", i) + rec * 3 for i in range(300)]
        out, end, lost = self.reading(10 ** 8, blocks)
        self.assertEqual(([x for _, x in out][:len(blocks)], end, lost), (blocks, 0, 0))
        blocks = [rec * 3] * 300  # Nobody takes the packets until the end, so most of them don't fit.
        out, end, lost = self.reading(100_000, blocks, wait=.3)
        self.assertEqual((end, lost > 0, len(out) * 3 + lost), (0, True, 900))

    def test_reader_ends_early(self):
        from unittest import mock
        from wavelength import capture, engine
        for code, words in (("import sys; sys.exit()", "ended unexpectedly"),
                            ("import os,struct; os.write(1, struct.pack('<IQ', 0xFFFFFFF1, 6))", "Device not configured")):
            sock = mock.Mock(fileno=lambda: 0, get_blen=lambda: 4096, get_stats=lambda: (0, 0))
            c = capture.Capture(engine.Engine())
            with mock.patch.object(capture.supersocket, "L2bpfListenSocket", lambda **k: sock), mock.patch.object(
                    capture.fcntl, "ioctl", lambda *a: struct.pack("I", 1)), mock.patch.object(capture, "READER", [sys.executable, "-c", code]):
                c.start("en0", False)
                end = time.time() + 10
                while c.running and time.time() < end:
                    time.sleep(.01)
            self.assertIn(words, c.error)
            self.assertFalse(c.running)
            self.assertTrue(sock.close.called)
            c.stop()

    def test_split_frames(self):
        from wavelength.reader import split as split_frames
        frame = lambda data, orig: struct.pack("<IIIIH", 5, 250000, len(data), orig, 18) + data + \
            b"\0" * (-(18 + len(data)) % 4)
        self.assertEqual(split_frames(frame(b"abcde", 5) + frame(b"xy", 90)), [(5.25, b"abcde", 5), (5.25, b"xy", 90)])
        self.assertEqual(split_frames(b""), [])


class Filters(Base):
    def test_matches(self):
        self.load()
        total = self.count("")
        self.assertEqual(self.count("tcp") + self.count("not tcp"), total)
        self.assertEqual(self.count("arp"), 2)
        self.assertEqual(self.count("icmp"), 10)
        self.assertEqual(self.count("in or out or pass"), total)
        self.assertEqual(self.count("tcp port 80 text \"printer STATUS\""), 1)
        self.assertEqual(self.count("ip 203.0.113.0/24 and port 20-25 and flag rst"), 1)
        self.assertEqual(self.count("size >= 1000"), total - self.count("size < 1000"))
        self.assertGreater(self.count("host video.example"), 10)
        self.assertEqual(self.count("hex \"53 53 48 2d\""), 2)
        self.assertEqual(self.count("arp or icmp and out"), 7)
        self.assertEqual(self.count("443"), self.count("port 443"))
        self.assertEqual(self.count("203.0.113.0/24 80"), self.count("ip 203.0.113.0/24 and port 80"))

    def test_tcpdump_forms(self):
        self.load()
        for bpf, own in (("tcp dst port 443", "tcp and dport 443"), ("host 203.0.113.10 && !tcp", "ip 203.0.113.10 and not tcp"),
                         ("src net 192.168.0.0/16 || arp", "src 192.168.0.0/16 or arp"), ("ip", "ipv4"), ("not ip", "arp"),
                         ("ip and udp portrange 53-60", "udp port 53-60"), ("ip host 203.0.113.10", "ip 203.0.113.10"),
                         ("ether host 02:00:00:00:00:01", "mac 02:00:00:00:00:01"), ("greater 1000", "size >= 1000"),
                         ("src host 192.168.1.20 and (tcp or udp)", "src 192.168.1.20 and (tcp or udp)")):
            self.assertEqual(self.count(bpf), self.count(own), bpf)
            self.assertGreater(self.count(bpf), 0, bpf)
        self.assertEqual(self.count("ip6"), 0)

    def test_errors_are_explained(self):
        for bad in ("bogus", "port", "port x", "ip 1.2.3", "(tcp", "tcp)", "tcp and", "\"x\"", "size big",
                    "\"open", "not", "(" * 1900, "flag zzz", "hex zz", "port ٣"):
            with self.assertRaises(FilterError, msg=bad):
                compile_filter(bad)


class Engine(Base):
    def test_connections_add_up(self):
        self.load()
        ids = [c for c in self.e.conn_rows()]
        self.assertEqual(sum(c["in_p"] + c["out_p"] for c in ids), self.count("not arp"))
        web = next(c for c in ids if c["rport"] == 80)
        self.assertEqual((web["host"], web["state"], web["app"]), ("printer.example.com", "closed", "HTTP"))
        self.assertEqual(next(c for c in ids if c["rport"] == 22)["state"], "reset")

    def test_stream(self):
        self.load()
        c = next(c for c in self.e.conn_rows() if c["rport"] == 80)
        s = self.e.stream(c["id"])[1]
        self.assertEqual([x[0] for x in s], ["out", "in"])
        self.assertTrue(s[1][1].endswith(b"Tray 2 is empty.</p>\n"))

    def stream_of(self, parts, start=0xFFFFFFF0):
        self.e.ingest(1, 1, ms.tcp(ms.ME, 9, "203.0.113.1", 80, start - 1, 0, 2), 60, False)
        for off, data in parts:
            self.e.ingest(2, 1, ms.tcp(ms.ME, 9, "203.0.113.1", 80, start + off, 0, 24, data), 60, False)
        return [(bytes(b), m) for _, b, m in self.e.stream(1)[1]]

    def test_stream_reorders_and_drops_repeats_across_wraparound(self):
        text = bytes(range(65, 91)) * 2
        parts = [(20, text[20:30]), (0, text[:12]), (0, text[:12]), (8, text[8:20]), (30, text[30:]), (4, text[4:6])]
        self.assertEqual(self.stream_of(parts), [(text, 0)])

    def test_stream_marks_missing_bytes(self):
        self.assertEqual(self.stream_of([(0, b"abc"), (10, b"xyz")]), [(b"abc", 0), (b"xyz", 7)])

    def exchange(self, *steps):
        """steps: (from me?, seq, ack, flags, data)"""
        for mine, seq, ack, flags, data in steps:
            a, b = (ms.ME, 9), ("203.0.113.1", 80)
            self.e.ingest(1, 1, ms.tcp(*(a if mine else b), *(b if mine else a), seq, ack, flags, data), 60, False)
        return [tuple(c) for c in self.e.stream(1)[1]]

    def test_stream_keeps_turns_in_order_after_a_missed_packet(self):
        got = self.exchange((1, 100, 500, 24, b"ask1"), (0, 503, 104, 24, b"wer1"), (1, 104, 507, 24, b"ask2"),
                            (0, 507, 108, 24, b"answer2"))
        self.assertEqual(got[0], ("out", b"ask1", 0))
        got = self.exchange((1, 108, 514, 24, b"ask3"), (0, 520, 112, 24, b"late"), (1, 112, 524, 24, b"ask4"))
        self.assertEqual([c[0] for c in got[-4:]], ["in", "out", "in", "out"])
        self.assertEqual(got[-2:], [("in", b"late", 6), ("out", b"ask4", 0)])

    def test_stream_joined_midway_out_of_order(self):
        self.assertEqual(self.exchange((0, 510, 1, 24, b"second"), (0, 505, 1, 24, b"first")), [("in", b"firstsecond", 0)])

    def test_buffer_limit(self):
        old = engine.MAX_PACKETS, engine.TRIM
        engine.MAX_PACKETS, engine.TRIM = 100, 10
        try:
            self.load()
        finally:
            engine.MAX_PACKETS, engine.TRIM = old
        first = self.e.packets[0].no
        self.assertLessEqual(len(self.e.packets), 110)
        self.assertEqual(self.e.get(first + 5).no, first + 5)
        self.assertIsNone(self.e.get(first - 1))

    def test_nettop(self):
        t = engine.parse_nettop("time,,interface\n1,My App.12,,\n1,tcp4 10.0.0.2:500<->1.2.3.4:443,en0\n"
                                "1,tcp6 fe80::1%en0.600<->2001:db8::1.80,en0\n1,b.3,,\n1,udp4 *:5353<->*:*,\n", "TCP", {})
        self.assertEqual(t[("TCP", 500, "1.2.3.4", 443)], ("My App", 12))
        self.assertEqual(t[("TCP", 600, "2001:db8::1", 80)], ("My App", 12))
        self.assertEqual(t[("TCP", 5353)], ("b", 3))

    def test_speed(self):
        recs = records()
        t = time.time()
        for r in recs * 5:
            self.e.ingest(*r, True)
        print("\n%d packets a second" % (len(recs) * 5 / (time.time() - t)))


class Rules(Base):
    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "sub", "rules.json")

    def run_rules(self, *items):
        r = rules.Rules(self.path)
        r.replace(items)
        self.e.on_live_packet = r.check
        for rec in records():
            self.e.ingest(*rec, True)
        return r.take_alerts()

    def test_match_alarm_and_pause(self):
        got = self.run_rules({"name": "Pings", "filter": "icmp and out", "alarm": "match", "count": 3, "seconds": 5},
                             {"filter": "icmp", "alarm": "match", "on": False}, {"filter": "icmp", "alarm": "none"})
        self.assertEqual([a.rule for a in got], ["Pings"])
        self.assertEqual(got[0].packet.proto, "ICMP")

    def test_traffic_alarm(self):
        self.assertTrue(self.run_rules({"alarm": "traffic", "kbps": 100}))
        self.assertFalse(self.run_rules({"alarm": "traffic", "kbps": 100000}))
        self.assertFalse(self.run_rules({"alarm": "traffic", "kbps": 100, "filter": "dns"}))

    def test_saved_and_damaged_files(self):
        r = rules.Rules(self.path)
        r.replace([{"filter": "ip 10.0.0.1", "alarm": "match"}])
        self.assertEqual(rules.Rules(self.path).items, r.items)
        with self.assertRaises(FilterError):
            r.replace([{"filter": "bogus"}])
        self.assertEqual(len(r.items), 1)
        with open(self.path, "w") as f:
            f.write("{broken")
        self.assertTrue(rules.Rules(self.path).problem)
        self.assertTrue(os.path.exists(self.path + ".damaged"))


class Tree(unittest.TestCase):
    def walk(self, nodes):
        for n in nodes:
            yield n
            yield from self.walk(n[4])

    def test_fields_point_at_their_bytes(self):
        from wavelength import tree
        data = next(r[2] for r in records() if b"GET /status" in r[2])
        top = tree.build(1, data)
        self.assertEqual([n[0] for n in top], ["Ethernet", "IPv4", "TCP", "HTTP Request"])
        port = next(n for n in top[2][4] if n[0] == "Destination port")
        self.assertEqual(int.from_bytes(data[port[2]:port[3]], "big"), 80)
        self.assertEqual(top[-1][3], len(data))

    def test_flags_and_checksums(self):
        from wavelength import tree
        data = next(r[2] for r in records() if b"GET /status" in r[2])
        flat = {(n[0], n[1]) for n in self.walk(tree.build(1, data))}
        self.assertIn(("Push (PSH)", "....1...  Set"), flat)
        self.assertIn(("Synchronize (SYN)", "......0.  Not set"), flat)
        self.assertIn(("Destination port", "80 (http)"), flat)
        self.assertEqual(sum("(correct)" in v for k, v in flat if k == "Checksum"), 2)
        bad = data[:-1] + b"?"
        self.assertEqual(sum("(wrong" in n[1] for n in self.walk(tree.build(1, bad)) if n[0] == "Checksum"), 1)

    def test_damaged_packets_never_raise(self):
        from wavelength import tree
        r, recs = random.Random(2), records()
        for _ in range(1500):
            _, link, data, _ = r.choice(recs)
            b = bytearray(data[:r.randrange(len(data) + 1)])
            for _ in range(r.randrange(6)):
                if b:
                    b[r.randrange(min(len(b), 120))] = r.randrange(256)
            for n in self.walk(tree.build(link, bytes(b))):
                self.assertLessEqual(n[3] or 0, len(b), n)


if __name__ == "__main__":
    unittest.main()
