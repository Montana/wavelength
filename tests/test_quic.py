"""QUIC and HTTP/3 against sessions made by aioquic, and looking up programs."""
import base64
import ctypes
import gzip
import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import make_sample as ms  # noqa: E402
from wavelength import engine, http2, http3, programs, quic, tls, web  # noqa: E402

FAR = "203.0.113.1"
with gzip.open(os.path.join(ROOT, "tests", "data", "quic.json.gz")) as f:
    SESSIONS = json.load(f)
STORED = SESSIONS.pop("stored")


def load(name):
    """(datagrams, keys, {(side, stream): (headers, body)})."""
    s = SESSIONS[name]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "k")
        with open(path, "w") as f:
            f.write(s["keys"])
        keys = tls.KeyLog(path).load()
    want = {("client" if k.split()[0] == "out" else "server", int(k.split()[1])): (h, base64.b64decode(b)) for k, (h, b) in s["messages"].items()}
    return [(w, base64.b64decode(d)) for w, d in s["wire"]], keys, want


def found(s):
    return {(side, n): (h, bytes(b)) for side in ("client", "server") for n, (h, b, _) in s.http.messages[side].items()}


def capture(wire):
    e = engine.Engine()
    for way, data in wire:
        a, b = ((ms.ME, 5000), (FAR, 443)) if way == "out" else ((FAR, 443), (ms.ME, 5000))
        f = ms.udp(*a, *b, data)
        e.ingest(1, 1, f, len(f), False)
    return e


class Quic(unittest.TestCase):
    def test_standard_keys(self):  # RFC 9001, A.1, and RFC 9369, A.1.
        for version, client in ((1, "fa044b2f42a3fd3b46fb255c"), (0x6B3343CF, "91f73e2351d8fa91660e909f")):
            o = quic.Opening()
            o._set_initial("out", version, bytes.fromhex("8394c8f03e515708"))
            self.assertEqual(o.initial["out"].iv.hex(), client)

    def test_every_session(self):
        for name in SESSIONS:
            wire, keys, want = load(name)
            s = quic.decrypt(wire, keys)
            self.assertEqual((s.problem, s.host, s.failed), ("", "www.example.com", 0), name)
            self.assertEqual(found(s), want, name)
            self.assertEqual(len(want), 12)
            self.assertTrue(all(m[2] for side in s.http.messages.values() for m in side.values()))

    def test_stored_headers(self):
        t = http3.Table()
        t.capacity = 4096
        for table, block, want in STORED:
            table, block = base64.b64decode(table), base64.b64decode(block)
            for i in range(len(table)):  # Instructions can be split anywhere.
                t.feed(table[i:i + 1])
            self.assertEqual(t.decode(block), [tuple(x) for x in want])
        self.assertGreater(len(t.rows), 10)
        # Headers can arrive before the table entries they need. They have to wait.
        early, n = http3.Http3(), next(i for i, x in enumerate(STORED) if base64.b64decode(x[1])[0])
        block = base64.b64decode(STORED[n][1])
        early.feed("server", 0, bytes((1, len(block))) + block, True)
        early.feed("client", 2, b"\x00\x04\x03\x01\x50\x00", False)
        self.assertEqual(early.messages["server"], {})
        early.feed("server", 3, b"\x02" + b"".join(base64.b64decode(x[0]) for x in STORED[:n + 1]), False)
        self.assertEqual(early.messages["server"][0][0], dict(map(tuple, STORED[n][2])))
        self.assertTrue(early.messages["server"][0][2])

    def test_large_page_unpacks(self):
        lib = ctypes.CDLL("/usr/lib/libcompression.dylib")
        lib.compression_encode_buffer.restype = ctypes.c_size_t
        raw, out = b"<p>the same line</p>" * 100_000, ctypes.create_string_buffer(100_000)
        n = lib.compression_encode_buffer(out, ctypes.c_size_t(100_000), raw, ctypes.c_size_t(len(raw)), None, 0xB02)
        self.assertEqual(web._unpack(out.raw[:n], "br"), (raw, ""))

    def test_order(self):
        """Late packets and copies change nothing."""
        r = random.Random(3)
        for name in SESSIONS:
            wire, keys, want = load(name)
            for _ in range(10):
                mixed = sorted(enumerate(wire), key=lambda x: x[0] + r.random() * 6 if x[0] > 12 else x[0])
                mixed = [x for _, x in mixed for x in ([x] if r.random() < .9 else [x, x])]
                self.assertEqual(found(quic.decrypt(mixed, keys)), want)

    def test_loss(self):
        wire, keys, want = load("aes256")
        big = max(range(len(wire)), key=lambda i: (i > 60 and wire[i][0] == "in") * len(wire[i][1]))
        s = quic.decrypt(wire[:big] + wire[big + 1:], keys)
        got = found(s)
        self.assertIn("not captured", s.problem)
        self.assertTrue(all(want[k][1].startswith(b) for k, (_, b) in got.items()))
        self.assertFalse(all(m[2] for m in s.http.messages["server"].values()))

    def test_what_cannot_be_read(self):
        wire, keys, _ = load("aes128")
        self.assertIn("no keys", quic.decrypt(wire, {b"x": {}}).problem)
        self.assertIn("start", quic.decrypt(wire[20:], keys).problem)
        wrong = {k: {n: bytes(len(v)) for n, v in x.items()} for k, x in keys.items()}
        self.assertIn("don't fit", quic.decrypt(wire, wrong).problem)
        self.assertTrue(quic.decrypt(wire, keys, 2000).cut)

    def test_damage(self):
        r = random.Random(5)
        for name in SESSIONS:
            wire, keys, _ = load(name)
            for _ in range(25):
                bad = [(w, bytearray(d)) for w, d in wire]
                for _ in range(8):
                    d = r.choice(bad[:r.choice((3, len(bad)))])[1]
                    if d:
                        d[r.randrange(min(len(d), 60))] = r.randrange(256)
                        if r.random() < .2:
                            del d[r.randrange(len(d)):]
                quic.decrypt([(w, bytes(d)) for w, d in bad], keys)
        s = quic.Session({}, 1000)
        for _ in range(3000):  # Frames that were decrypted can still hold anything.
            try:
                s._frames("in", r.randbytes(40), True)
            except IndexError:
                pass
            h = http3.Http3()
            for _ in range(4):
                h.feed(r.choice(("client", "server")), r.randrange(12), r.randbytes(20), r.random() < .3)

    def test_in_the_app(self):
        wire, keys, want = load("chacha")
        e = capture(wire)
        self.assertEqual({(p.conn.host, p.conn.app) for p in e.packets}, {("www.example.com", "QUIC")})  # Without any keys.
        self.assertEqual(web.items(e.packets), [])
        got = web.items(e.packets, keys)
        self.assertEqual(len(got), 7)  # Six pages and one form.
        self.assertTrue(all(x.complete and x.host == "www.example.com" for x in got))
        self.assertEqual(next(x for x in got if x.path == "/page/3").data, b"<p>line 3</p>\n" * 400)
        text, problem, cut = web.quic_text(e.packets, keys)
        self.assertEqual((problem, cut, len(text), text[0][0], text[1][0]), ("", False, 12, "out", "in"))
        self.assertTrue(text[0][1].startswith(b":method: GET\n:scheme: https\n:authority: www.example.com\n:path: /page/0\n"), text[0][1])
        self.assertEqual(http2.first_values([("a", "1"), ("b", "2"), ("a", "3")]), {"a": "1", "b": "2"})
        self.assertIn(b"<p>line 3</p>", b"".join(x[1] for x in text))


class Programs(unittest.TestCase):
    def test_sockets_of_this_mac(self):
        with socket.socket() as a, socket.socket() as b, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u, \
                socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v:
            a.bind(("127.0.0.1", 0))
            a.listen()
            b.connect(a.getsockname())
            u.bind(("127.0.0.1", 0))
            v.connect(("::1", 9))
            p = programs.Programs()
            self.assertTrue(p.read_fast())
            t, me = p.table(), (p.name(os.getpid()), os.getpid())
            self.assertTrue(me[0])
            self.assertEqual(t["TCP", b.getsockname()[1], "127.0.0.1", a.getsockname()[1]], me)
            self.assertEqual(t["UDP", u.getsockname()[1]], me)
            self.assertEqual(t["UDP", v.getsockname()[1], "::1", 9], me)

    def test_damaged_list(self):
        p, r = programs.Programs(), random.Random(2)
        raw = p._list(b"net.inet.tcp.pcblist_n")
        self.assertTrue(programs.parse_sockets(raw, "TCP"))
        for _ in range(200):
            b = bytearray(raw[:r.randrange(3000)])
            for _ in range(min(len(b), 5)):
                b[r.randrange(len(b))] = r.randrange(256)
            programs.parse_sockets(bytes(b), "TCP")
        self.assertEqual(programs.parse_sockets(b"", "TCP"), [])

    def test_short_connections(self):
        """Another program connects and leaves at once. Its name has to be found all the same."""
        server = socket.create_server(("127.0.0.1", 0), backlog=50)
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    server.accept()[0].close()
                except OSError:
                    return

        threading.Thread(target=serve, daemon=True).start()
        port, e, stop = server.getsockname()[1], engine.Engine(), threading.Event()
        e.reset("live")
        e.local = {"127.0.0.1"}
        t = threading.Thread(target=programs.Programs().run, args=(e, stop), daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(stop.set)
        time.sleep(0.3)
        ports = []
        for _ in range(8):
            code = "import socket,time;s=socket.create_connection(('127.0.0.1',%d));print(s.getsockname()[1],flush=True);time.sleep(.15)" % port
            ports.append(int(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout))
            f = ms.tcp("127.0.0.1", ports[-1], "127.0.0.1", port, 1, 1, 2, b"")
            e.ingest(1, 1, f, len(f), True)
        time.sleep(0.5)
        self.assertTrue(all(c.process for c in e.conns.values()), [c.process for c in e.conns.values()])
        self.assertEqual(len(e.conns), 8)


if __name__ == "__main__":
    unittest.main()
