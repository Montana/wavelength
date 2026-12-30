"""Log tools, call audio, web contents, scheduled reports, alarm actions and file formats."""
import csv
import gzip
import io
import math
import os
import sys
import tempfile
import time
import unittest
import warnings
import wave
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import make_sample as ms  # noqa: E402
from wavelength import audio, capfile, disklog, engine, logs, report, rules, voip, web  # noqa: E402
from wavelength.filters import FilterError  # noqa: E402

SAMPLE = os.path.join(ROOT, "samples", "sample.pcap")
with open(SAMPLE, "rb") as _f:
    RECORDS = list(capfile.read_packets(_f))


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name
        self.e = engine.Engine()

    def path(self, name):
        return os.path.join(self.dir, name)

    def load(self):
        for r in RECORDS:
            self.e.ingest(*r, False)

    def save(self, name, records, link=1):
        with open(self.path(name), "wb") as f:
            w = capfile.Writer(f, link)
            for r in records:
                self.assertTrue(w.write(*r))
        return self.path(name)

    def read(self, path):
        with open(path, "rb") as f:
            return list(capfile.read_packets(f))


class Formats(Base):
    def test_pcapng(self):
        mixed = [(1767200000.123456, 1, b"abc", 90), (1767200001.5, 0, b"\2\0\0\0", 4), (1767200002.0, 1, b"", 0)]
        with open(self.path("x.pcapng"), "wb") as f:
            w = capfile.NgWriter(f)
            for r in mixed:
                w.write(*r)
        self.assertEqual([r[1:] for r in self.read(self.path("x.pcapng"))], [r[1:] for r in mixed])
        self.assertAlmostEqual(self.read(self.path("x.pcapng"))[0][0], mixed[0][0], places=5)
        from scapy.utils import RawPcapNgReader  # A second opinion on the format.
        with RawPcapNgReader(self.path("x.pcapng")) as r:
            self.assertEqual([bytes(data) for data, _ in r], [m[2] for m in mixed])

    def test_table_and_text(self):
        self.load()
        out = io.StringIO()
        report.write_packets(out, self.e.packets[:50])
        rows = list(csv.reader(io.StringIO(out.getvalue())))
        self.assertEqual((len(rows), rows[1][3]), (51, "ARP"))
        out = io.StringIO()
        report.write_packets(out, self.e.packets[:1], True)
        self.assertIn("ff ff ff ff ff ff 02 00", out.getvalue())


class Logs(Base):
    def test_search(self):
        a, b = self.save("a.pcap", RECORDS[:1500]), self.save("b.pcap", RECORDS[1500:])
        with open(self.path("bad.pcap"), "wb") as f:
            f.write(b"not a capture")
        self.load()
        for text in ("dns", "text \"Tray 2\"", "sip or rtp"):
            fn = logs.compile_filter(text)
            r = logs.search([a, b, self.path("bad.pcap")], text)
            self.assertEqual([x[2] for x in r.records], [p.data for p in self.e.packets if fn(p)], text)
            self.assertEqual((sum(r.counts.values()), len(r.problems), r.full), (len(r.records), 1, False))
        self.assertEqual(logs.search([a], "dns", stop=lambda: True).records, [])
        with self.assertRaises(FilterError):
            logs.search([a], "bogus")

    def test_join_sorts_by_time(self):
        a, b = self.save("a.pcap", RECORDS[::2]), self.save("b.pcap", RECORDS[1::2])
        out = self.path("joined.pcapng")
        self.assertEqual(logs.join([a, b], out), len(RECORDS))
        got = self.read(out)
        self.assertEqual(sorted(r[2] for r in got), sorted(r[2] for r in RECORDS))
        self.assertEqual([r[0] for r in got], sorted(r[0] for r in got))
        with self.assertRaises(OSError):
            logs.join([a, out], out)
        self.assertEqual(self.read(out), got)
        with open(self.path("bad.pcap"), "wb") as f:
            f.write(b"bad")
        with self.assertRaises(capfile.CaptureFormatError):
            logs.join([a, self.path("bad.pcap")], out)
        self.assertEqual(self.read(out), got)  # A failed join leaves the old result alone.
        self.assertFalse(os.path.exists(out + ".part"))

    def test_split(self):
        made = logs.split(SAMPLE, self.dir, 1_000_000)
        self.assertEqual(len(made), 4)
        self.assertTrue(all(os.path.getsize(p) <= 1_000_000 for p in made))
        self.assertEqual([r[2] for p in made for r in self.read(p)], [r[2] for r in RECORDS])
        with self.assertRaises(FileExistsError):
            logs.split(SAMPLE, self.dir, 1_000_000)

    def test_log_started_by_an_alarm(self):
        log = disklog.DiskLog({"on": False, "folder": self.path("logs")})
        self.load()
        log.begin("en0", now=True)
        for p in self.e.packets[:10]:
            log.write(p)
        log.end()
        self.assertEqual(len(self.read(log.path)), 10)
        self.assertFalse(log.complete)  # The packets before the alarm are not in it.


class Audio(Base):
    def test_tables_match_python(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                import audioop
            except ImportError:  # Removed in Python 3.13.
                self.skipTest("no audioop")
        every = bytes(range(256))
        for name, fn in (("PCMU", audioop.ulaw2lin), ("PCMA", audioop.alaw2lin)):
            self.assertEqual(list(memoryview(fn(every, 2)).cast("h")), audio.TABLES[name], name)

    def test_sample_call(self):
        self.load()
        tracks = audio.call_tracks(self.e.packets, 1)
        self.assertEqual([(t[0], len(t[2])) for t in tracks], [("out", 64000), ("in", 64000)])
        got = tracks[1][2]
        self.assertFalse(any(got[17 * 160:18 * 160]))  # A lost packet becomes silence, so the rest stays in time.
        for (_, _, s), tone in zip(tracks, (440, 660)):
            power = lambda f: abs(sum(v * complex(math.cos(2 * math.pi * f * i / 8000), math.sin(2 * math.pi * f * i / 8000))
                                      for i, v in enumerate(s[8000:10400])))
            self.assertGreater(power(tone), 20 * max(power(tone + 200), power(tone - 200)))
        out = io.BytesIO()
        self.assertAlmostEqual(audio.write_wav(out, tracks), 8.03, places=2)
        out.seek(0)
        with wave.open(out) as w:
            self.assertEqual((w.getnchannels(), w.getframerate(), w.getsampwidth()), (2, 8000, 2))
            data = memoryview(w.readframes(w.getnframes())).cast("h")
        self.assertEqual(list(data[1::2][:64000]), list(tracks[0][2]))  # Sent audio on the right.
        self.assertEqual(audio.call_tracks(self.e.packets, 2), [])

    def test_header_extras(self):
        self.assertEqual(audio.media(b"\x80\0" + bytes(10) + b"abc", 0, 15), b"abc")
        packet = b"\xb1\0" + bytes(10) + b"CSRC" + b"\0\0\0\1EXTN" + b"abc" + b"\0\0\3"
        self.assertEqual(audio.media(packet, 0, len(packet)), b"abc")

    def test_huge_clock_jumps_stay_small(self):
        for i, stamp in enumerate((0, 2 ** 31, 5, 2 ** 32 - 1)):
            self.e.ingest(i * .02, 1, ms.udp(ms.ME, 1, ms.GW, 2, ms.rtp(i, stamp, 1)), 214, False)
        _, samples = audio.track(self.e.packets, "PCMU")
        self.assertLess(len(samples), 8000 * 5)

    def test_quality(self):
        self.assertAlmostEqual(audio.quality("PCMU", 0, 0), 4.4, places=1)
        self.assertGreater(audio.quality("PCMU", 0, 0), audio.quality("G729", 0, 0))
        falling = [audio.quality("PCMU", x, 5) for x in (0, .01, .05, .2, 1)]
        self.assertEqual(falling, sorted(falling, reverse=True))
        self.assertGreaterEqual(falling[-1], 1)
        self.assertIsNone(audio.quality("opus", 0, 0))

    def test_encrypted_audio_is_marked(self):
        body = "c=IN IP4 1.1.1.1\r\nm=audio 4000 RTP/SAVP 0 101\r\na=rtpmap:101 telephone-event/8000\r\n"
        self.assertEqual(voip.parse_sdp(body)[0][3], {0: ("PCMU encrypted", 8000), 101: ("telephone-event", 8000)})


class Web(Base):
    def talk(self, *turns, port=5000, drop=()):
        """turns: (sent by this Mac?, data). Splits data into 1000-byte packets."""
        seq, ip, n = {True: 100, False: 900}, "203.0.113.1", 0
        for mine in (True, False):
            a, b = ((ms.ME, port), (ip, 80)) if mine else ((ip, 80), (ms.ME, port))
            self.e.ingest(1, 1, ms.tcp(*a, *b, seq[mine] - 1, 0 if mine else 100, 2 if mine else 18), 60, False)
        for mine, data in turns:
            a, b = ((ms.ME, port), (ip, 80)) if mine else ((ip, 80), (ms.ME, port))
            for i in range(0, len(data), 1000):
                part, n = data[i:i + 1000], n + 1
                if n not in drop:
                    self.e.ingest(2 + n, 1, ms.tcp(*a, *b, seq[mine], seq[not mine], 24, part), 60, False)
                seq[mine] += len(part)
        return web.items(self.e.packets)

    ASK = b"GET /a/%s HTTP/1.1\r\nHost: h.example\r\n\r\n"

    def test_sample(self):
        self.load()
        (x,) = web.items(self.e.packets)
        self.assertEqual((x.host, x.path, x.method, x.status, x.kind, x.complete), ("printer.example.com", "/status", "GET", "200", "text/html", True))
        self.assertTrue(x.data.endswith(b"Tray 2 is empty.</p>\n"))

    def test_encodings_and_order(self):
        page = b"hello world " * 500
        packed, raw = gzip.compress(page), zlib.compressobj(wbits=-15)
        bare = raw.compress(page) + raw.flush()
        chunks = b"".join(b"%x;x=1\r\n%s\r\n" % (len(packed[i:i + 30]), packed[i:i + 30]) for i in range(0, len(packed), 30)) + b"0\r\n\r\n"
        got = self.talk((True, self.ASK % b"1" + self.ASK % b"2" + b"HEAD /h HTTP/1.1\r\n\r\n" + self.ASK % b"3" + self.ASK % b"4"),
                        (False, b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n" + chunks +
                         b"HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n" +
                         b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n" +
                         b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: %d\r\n\r\n" % len(bare) + bare +
                         b"HTTP/1.1 200 OK\r\nContent-Type: Image/PNG; x\r\n\r\nuntil the end"))
        self.assertEqual([(x.path, x.data, x.complete) for x in got],
                         [("/a/1", page, True), ("/a/3", page, True), ("/a/4", b"until the end", True)])
        self.assertEqual(got[2].kind, "image/png")

    def test_sent_data_and_missing_packets(self):
        got = self.talk((True, b"POST /form HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\na=b&c"),
                        (False, b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + b"x" * 5000), drop=(4,))
        self.assertEqual([(x.status, len(x.data), x.complete) for x in got], [("sent", 5, True), ("200", 5000, False)])
        self.assertIn("not captured", got[1].note)

    def test_bomb_and_damage(self):
        bomb = gzip.compress(bytes(web.LIMIT * 3))
        self.assertEqual(len(web._unpack(bomb, "gzip")[0]), web.LIMIT)
        self.assertEqual(web._unpack(b"junk", "gzip")[0], b"junk")
        self.assertIn("zstd", web._unpack(b"x", "zstd")[1])
        self.assertEqual(web._unpack(b"x", "br"), (b"x", "The compressed data is damaged"))
        for bad in (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nab",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\nx", b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nx",
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"):
            self.e.reset("file")
            self.talk((True, self.ASK % b"1"), (False, bad))

    def test_file_names_are_safe(self):
        name = lambda path, kind="", taken=(): web.file_name(web.Item(1, "h", path, "GET", "200", kind, b"", True, ""), taken)
        self.assertEqual([name("/../../etc/passwd"), name("/a/%2e%2e%2f"), name("/"), name("/.bashrc"), name("/x.jpg?y=/z", "image/jpeg"),
                          name("/run.command", "text/html"), name("/a.png", "image/png", {"a.png", "a-2.png"})],
                         ["passwd.bin", "2e_2e_2f.bin", "index.bin", "bashrc.bin", "x.jpg", "run.command.html", "a-3.png"])


class Reports(Base):
    def test_schedule(self):
        self.load()
        s = report.Schedule({"on": True, "minutes": 10, "keep": 2, "folder": self.path("r")})
        t = 1767200000
        s.begin(t)
        self.assertIsNone(s.check(self.e, "x", t + 599))
        self.assertTrue(s.check(self.e, "x", t + 600))
        self.assertIsNone(s.check(self.e, "x", t + 1100))
        with open(self.path("r/mine.html"), "w"):
            pass
        s.check(self.e, "x", t + 1200)
        last = s.check(self.e, "x", t + 1300, last=True)
        self.assertEqual(len(os.listdir(self.path("r"))), 3)  # The newest two and the file that isn't ours.
        self.assertTrue(os.path.exists(last) and os.path.exists(self.path("r/mine.html")))
        self.assertIsNone(s.check(self.e, "x", t + 99999, last=True))
        off = report.Schedule({"folder": self.path("none")})
        off.begin(t)
        self.assertIsNone(off.check(self.e, "x", t + 99999, last=True))
        for bad in ({"minutes": 0}, {"kind": "exe"}, {"folder": "x"}, {"minutes": "x"}):
            with self.assertRaises(ValueError):
                report.clean_auto(bad)


class Rename(Base):
    def test_old_settings_are_taken_over_once(self):
        from wavelength import store
        old, new = self.path("Heddle"), self.path("Wavelength")
        self.assertEqual(store.adopt(old, new), "")
        self.assertFalse(os.path.exists(new))
        store.save(old + "/settings.json", {"log": {"folder": old + "/Logs", "on": True}, "report": {"folder": old + "er/x"}, "watch": {}})
        store.save(old + "/names.json", {"10.0.0.1": "Router"})
        self.assertEqual(store.adopt(old, new), "")
        self.assertEqual(store.load(new + "/settings.json", dict, {})[0],
                         {"log": {"folder": new + "/Logs", "on": True}, "report": {"folder": old + "er/x"}, "watch": {}})
        self.assertEqual(store.load(new + "/names.json", dict, {})[0], {"10.0.0.1": "Router"})
        self.assertFalse(os.path.exists(old))
        store.save(old + "/names.json", {})
        store.adopt(old, new)
        self.assertEqual(store.load(new + "/names.json", dict, {})[0], {"10.0.0.1": "Router"})

    def test_files_with_either_name_are_ours(self):
        for name in ("heddle", "wavelength"):
            self.assertTrue(disklog.OURS.fullmatch(name + "-20260101-000000-en0-0001.pcap"))
            self.assertTrue(report.OURS.fullmatch(name + "-report-20260101-000000.html"))


class Actions(Base):
    def test_rules(self):
        base = {"filter": "arp", "alarm": "match"}
        r = rules.clean({**base, "sound": "Ping", "run": "/usr/bin/say 'two words'", "log": True})
        self.assertEqual((r["sound"], rules.command(r["run"]), r["log"]), ("Ping", ["/usr/bin/say", "two words"], True))
        for bad in ({"sound": "../x"}, {"run": "say hi"}, {"run": "/bin/x 'open"}, {"run": "/bin/x\ny"}):
            with self.assertRaises(FilterError, msg=bad):
                rules.clean({**base, **bad})
        self.assertEqual(rules.clean(base)["run"], "")  # Rules saved by an older version.

    def test_the_program_gets_the_alert_but_never_as_code(self):
        from wavelength.rules_view import run_command
        out, trap = self.path("out"), self.path("trap")
        script = self.path("a script.sh")
        with open(script, "w") as f:
            f.write('#!/bin/sh\nprintf "%s|%s|%s" "$1" "$WAVELENGTH_RULE" "$WAVELENGTH_TEXT" > "' + out + '.tmp"\nmv "' + out + '.tmp" "' + out + '"\n')
        os.chmod(script, 0o700)
        self.load()
        text = "$(touch %s); `touch %s`" % (trap, trap)
        self.assertTrue(run_command(rules.Alert(1, "R", text, self.e.packets[0], False, {"run": '"%s" one' % script})))
        end = time.time() + 10
        while not os.path.exists(out) and time.time() < end:
            time.sleep(.02)
        with open(out) as f:
            self.assertEqual(f.read(), "one|R|" + text)
        self.assertFalse(os.path.exists(trap))
        self.assertFalse(run_command(rules.Alert(1, "R", "", self.e.packets[0], False, {"run": "/no/such/program"})))


if __name__ == "__main__":
    unittest.main()
