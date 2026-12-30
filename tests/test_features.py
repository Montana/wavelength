"""Disk logs, capture rules, names, network owners, statistics, new-device alarms and calls."""
import csv
import json
import os
import random
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import make_geo  # noqa: E402
import make_sample as ms  # noqa: E402
from wavelength import capfile, disklog, engine, gate, geo, names, report, stats, summary, tree, voip, watch  # noqa: E402
from wavelength.decode import dissect  # noqa: E402
from wavelength.filters import FilterError, compile_filter, quote  # noqa: E402

with open(os.path.join(ROOT, "samples", "sample.pcap"), "rb") as _f:
    RECORDS = list(capfile.read_packets(_f))
WEB = "8.8.8.8"  # A real address, so that it has an owner.


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name
        self.e = engine.Engine()
        names.BOOK.table = {}
        self.addCleanup(lambda: setattr(names.BOOK, "table", {}))

    def load(self, live=False):
        if live:
            self.e.reset("live")
        for r in RECORDS:
            self.e.ingest(*r, live)

    def add(self, frame, ts=1.0, live=False):
        self.e.ingest(ts, 1, frame, len(frame), live)
        return self.e.packets[-1] if self.e.packets else None

    def count(self, expr):
        fn = compile_filter(expr)
        return sum(1 for p in self.e.snapshot() if fn(p))


class DiskLog(Base):
    def log(self, **kw):
        log = disklog.DiskLog({"on": True, "folder": os.path.join(self.dir, "logs"), "file_mb": 1, "total_mb": 2, "days": 30, **kw})
        self.addCleanup(log.end)
        return log

    def files(self, log):
        return sorted(os.listdir(log.settings["folder"]))

    def feed(self, log, times=1):
        for _ in range(times):
            self.load()
            for p in self.e.snapshot():
                log.write(p)
            self.e.reset("file")

    def test_every_packet_is_written_and_files_are_split(self):
        log = self.log(total_mb=100)
        log.begin("en0")
        self.feed(log)
        log.end()
        folder, got = log.settings["folder"], []
        files = self.files(log)
        self.assertEqual(len(files), 4)  # 3.1 MB in files of at most 1 MB.
        for name in files:
            path = os.path.join(folder, name)
            self.assertLessEqual(os.path.getsize(path), 1_000_000)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with open(path, "rb") as f:
                got += [(link, data, n) for _, link, data, n in capfile.read_packets(f)]
        self.assertEqual(got, [r[1:] for r in RECORDS])
        self.assertTrue(log.complete)
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)

    def test_old_files_go_and_other_files_stay(self):
        log = self.log()
        folder = log.settings["folder"]
        os.makedirs(folder)
        for name, age in (("heddle-20200101-000000-en0-0001.pcap", 40), ("heddle-20200101-000000-en0-0002.pcap", 1),
                          ("holiday.pcap", 400), ("heddle-notes.pcap", 400)):
            path = os.path.join(folder, name)
            with open(path, "wb") as f:
                f.write(b"x")
            os.utime(path, (time.time() - age * 86400,) * 2)
        log.begin("en0")
        log.write(self.add(ms.udp(ms.ME, 1, ms.GW, 2, b"x")))
        left = self.files(log)
        self.assertNotIn("heddle-20200101-000000-en0-0001.pcap", left)  # Too old.
        self.assertIn("heddle-20200101-000000-en0-0002.pcap", left)
        self.feed(log, 2)
        log.end()
        left = self.files(log)
        ours = [n for n in left if disklog.OURS.fullmatch(n)]
        self.assertNotIn("heddle-20200101-000000-en0-0002.pcap", left)  # Over the size limit.
        self.assertTrue({"holiday.pcap", "heddle-notes.pcap"} <= set(left))
        self.assertLessEqual(sum(os.path.getsize(os.path.join(folder, n)) for n in ours), 2_000_000)
        self.assertIn(os.path.basename(log.path), left)
        self.assertFalse(log.complete)  # Part of this capture was deleted, so quitting must still ask.

    def test_off_and_failing(self):
        log = self.log(on=False)
        log.begin("en0")
        self.feed(log)
        self.assertFalse(os.path.exists(log.settings["folder"]))
        self.assertFalse(log.complete)
        blocker = os.path.join(self.dir, "file")
        with open(blocker, "w"):
            pass
        log = self.log(folder=os.path.join(blocker, "logs"))
        log.begin("en0")
        self.feed(log)
        self.assertIn("stopped logging", log.problem)
        self.assertFalse(log.active or log.complete)

    def test_settings(self):
        for bad in ({"total_mb": 1}, {"file_mb": "x"}, {"folder": "relative"}, {"file_mb": 0}):
            with self.assertRaises(disklog.LogError, msg=bad):
                self.log(**bad)
        self.assertFalse(disklog.DiskLog().settings["on"])


class CaptureRules(Base):
    def gated(self, *rules):
        g = self.e.gate = gate.Gate(os.path.join(self.dir, "g.json"))
        g.replace([{"action": a, "filter": f} for a, f in rules])
        return g

    def test_ignore(self):
        self.load()
        dns, total = self.count("dns"), len(self.e.packets)
        self.gated(("ignore", "dns"))
        seen = []
        self.e.on_live_packet = seen.append
        self.load(live=True)
        self.assertEqual((self.count("dns"), len(self.e.packets), self.e.ignored), (0, total - dns, dns))
        self.assertEqual(len(seen), total - dns)  # Logs and alarms don't see them either.
        self.assertFalse([c for c in self.e.conn_rows() if c["rport"] == 53])
        self.assertEqual([p.no for p in self.e.packets], list(range(1, total - dns + 1)))
        self.assertEqual(self.e.stats.totals["packets"], total - dns)
        self.load()  # Files are not affected.
        self.assertEqual(self.count("dns"), dns)

    def test_keep_and_order(self):
        self.gated(("keep", "http"))
        self.load(live=True)
        self.assertEqual({p.proto for p in self.e.packets}, {"HTTP"})
        self.gated(("keep", "host printer.example.com"), ("ignore", "tcp"))
        self.load(live=True)
        self.assertEqual({p.conn.rport for p in self.e.packets if p.conn}, {80})
        self.assertGreater(len(self.e.packets), 0)
        self.gated(("ignore", "tcp"), ("keep", "http"))
        self.load(live=True)
        self.assertEqual(len(self.e.packets), 0)

    def test_programs(self):
        self.gated(("ignore", "process safari"))
        self.e.reset("live")
        self.e.set_processes({("TCP", 5000, WEB, 443): ("Safari", 9), ("TCP", 5001, WEB, 443): ("Mail", 8)})
        for port in (5000, 5001):
            self.add(ms.tcp(ms.ME, port, WEB, 443, 1, 0, 2), live=True)
        self.assertEqual([p.sport for p in self.e.packets], [5001])

    def test_saved_and_checked(self):
        g = self.gated(("ignore", "arp"))
        self.assertEqual(gate.Gate(g.path).items, g.items)
        for bad in ("", "bogus", "conn 3", "tcp and call 1"):
            with self.assertRaises(FilterError, msg=bad):
                g.replace([{"action": "ignore", "filter": bad}])
        self.assertEqual(len(g.items), 1)
        g.replace([{"action": "ignore", "filter": "arp", "on": False}])
        self.assertIsNone(g.active)


class NamesAndPlaces(Base):
    def test_names(self):
        book = names.Names()
        book.open(os.path.join(self.dir, "names.json"))
        book.set("192.168.1.5", "  Office   printer ")
        book.set("AA-BB-CC-0-1-2", "Router")
        book.set("2001:DB8:0::1", "Server")
        again = names.Names()
        again.open(book.path)
        self.assertEqual(again.table, {"192.168.1.5": "Office printer", "aa:bb:cc:00:01:02": "Router", "2001:db8::1": "Server"})
        self.assertEqual((again.label("192.168.1.5"), again.label("1.1.1.1")), ("Office printer", "1.1.1.1"))
        book.set("192.168.1.5", "")
        self.assertNotIn("192.168.1.5", book.table)
        with self.assertRaises(ValueError):
            book.set("printer", "x")
        with open(book.path, "w") as f:
            f.write("[1]")
        again.open(book.path)
        self.assertTrue(again.problem and os.path.exists(book.path + ".damaged"))

    def test_name_filter(self):
        self.load()
        names.BOOK.table = {"203.0.113.90": "Old Printer"}
        self.assertEqual(self.count("name printer"), self.count("ip 203.0.113.90"))
        self.assertGreater(self.count("name \"old pr\""), 0)
        names.BOOK.table = {"02:00:00:00:00:01": "Router"}
        self.assertEqual(self.count("name router"), self.count("mac 02:00:00:00:00:01"))

    def test_places(self):
        g = geo.GEO.find(WEB)
        self.assertEqual((g.code, g.country, g.asn, g.owner), ("US", "United States", 15169, "Google LLC"))
        self.assertEqual(geo.GEO.find("2001:4860:4860::8888").asn, 15169)
        self.assertEqual(geo.GEO.find("193.0.6.139").code, "NL")
        for nothing in ("192.168.1.1", "10.0.0.1", "224.0.0.1", "fe80::1", "ff02::1", "02:00:00:00:00:01", "", "::"):
            self.assertEqual(geo.GEO.find(nothing), geo.NOWHERE, nothing)
        self.assertRegex(geo.GEO.date, r"20\d\d-\d\d")

    def test_missing_or_damaged_data(self):
        path = os.path.join(self.dir, "geo.bin")
        self.assertEqual(geo.Geo(path).find(WEB), geo.NOWHERE)
        with open(path, "wb") as f:
            f.write(geo.MAGIC + b"junk")
        g = geo.Geo(path)
        self.assertEqual(g.find(WEB), geo.NOWHERE)
        self.assertTrue(g.problem)

    def test_ranges_are_flattened(self):
        self.assertEqual(make_geo.flatten([(5, 9, 1), (10, 12, 1), (20, 29, 2)], 99), ([0, 5, 13, 20, 30], [0, 1, 0, 2, 0]))
        self.assertEqual(make_geo.flatten([(0, 99, 3)], 99), ([0], [3]))

    def test_place_filters(self):
        self.add(ms.udp(ms.ME, 5000, WEB, 5001, b"x"))
        self.add(ms.udp("193.0.6.139", 5000, ms.ME, 5001, b"x"))
        self.assertEqual([self.count(x) for x in ("country US", "country netherlands", "owner google", "owner AS15169",
                                                  "owner as1516", "not country us")], [1, 1, 1, 1, 0, 1])

    def test_text_search_and_quoting(self):
        self.load()
        self.assertGreater(self.count("dns and text \"www.example.com\""), 0)  # Only the Info column spells it with dots.
        for odd in ('a"b', "back\\slash", "two words", "(", 'x\\"'):
            self.add(ms.udp(ms.ME, 5000, ms.GW, 5001, b"<" + odd.encode() + b">"))
            self.assertGreaterEqual(self.count("text " + quote(odd)), 1, odd)


class Statistics(Base):
    def test_totals_agree(self):
        self.load()
        s = self.e.stats
        self.assertEqual(sum(g[0] for g in s.sizes), len(RECORDS))
        self.assertEqual(sum(g[1] for g in s.sizes), sum(r[3] for r in RECORDS))
        self.assertEqual((s.smallest, s.biggest), (min(r[3] for r in RECORDS), max(r[3] for r in RECORDS)))
        for t in (summary.sizes(self.e), summary.hosts(self.e), summary.devices(self.e)):
            for row in t.rows:  # Each row's filter finds exactly the packets that it counted.
                n = row.cells[t.heads.index("Packets")][1]
                extra = " and not arp" if t.title == "Top hosts" else ""
                self.assertEqual(self.count(row.filter + extra), n, row.filter)

    def test_size_groups(self):
        for n in (60, 79, 80, 1514, 1515):
            self.e.ingest(1, 1, b"\0" * 60, n, False)
        self.assertEqual([g[0] for g in self.e.stats.sizes], [2, 1, 0, 0, 0, 1, 1])

    def test_programs_survive_leaving_the_table(self):
        self.e.reset("live")
        with mock.patch.object(engine, "MAX_CONNS", 20):
            for i in range(50):
                self.add(ms.udp(ms.ME, 6000 + i, WEB, 99, b"x" * 100), live=True)
                self.e.set_processes({("UDP", 6000 + i): ("Mail" if i % 2 else "Say \"hi\"", 1)})
        rows = {r.key: r for r in summary.programs(self.e).rows}
        self.assertEqual({k: r.cells[3][1] for k, r in rows.items()}, {"Mail": 25, 'Say "hi"': 25})
        self.assertEqual(self.count(rows['Say "hi"'].filter), 25)

    def test_host_table_is_limited(self):
        s = stats.Stats(True)
        with mock.patch.object(stats, "MAX_HOSTS", 10):
            for i in range(100):
                s._host("h%d" % i, 0, i)
        self.assertLessEqual(len(s.hosts), 10)
        self.assertIn("h99", s.hosts)

    def test_devices(self):
        self.load()
        names.BOOK.table = {ms.GW: "Router"}
        rows = {r.key: [c[0] for c in r.cells] for r in summary.devices(self.e).rows}
        self.assertEqual(set(rows), {"02:00:00:00:00:01", "02:00:00:00:00:20"})  # Not broadcast.
        self.assertEqual(rows["02:00:00:00:00:01"][1:4], ["Router", "private address", ms.GW])
        self.assertEqual(watch.vendor("f0:18:98:11:22:33"), "Apple, Inc.")

    def test_countries(self):
        self.add(ms.udp(ms.ME, 1, WEB, 2, b"x" * 72))
        self.add(ms.udp(ms.ME, 1, "224.0.0.251", 2, b"x" * 72))
        self.add(ms.udp(ms.ME, 1, "203.0.113.5", 2, b"x" * 72))
        got = {r.cells[0][0]: (r.cells[2][1], r.cells[4][1], round(r.share, 2)) for r in summary.countries(self.e).rows}
        self.assertEqual(got, {"United States": (114, 1, .33), "Not known": (114, 1, .33)})

    def test_reports(self):
        self.load()
        self.add(ms.tcp(ms.ME, 7000, WEB, 443, 1, 1, 24, ms.client_hello("<script>x</script>")))
        self.add(ms.tcp(ms.ME, 7001, "9.9.9.9", 443, 1, 1, 24, ms.client_hello("=cmd()")))
        page = report.as_html(self.e, "a <b> capture")
        self.assertNotIn("<script", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("a &lt;b&gt; capture", page)
        for title in ("Protocols", "Top hosts", "Programs", "Packet sizes", "Devices", "Countries", "Calls"):
            self.assertIn("<h2>%s</h2>" % title, page)
        self.assertIn(geo.CREDIT_URL, page)
        path = os.path.join(self.dir, "r.csv")
        report.save(path, self.e, "")
        with open(path, encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))
        self.assertFalse([c for r in rows for c in r if c.startswith(("=", "+", "@"))])
        self.assertTrue(any("'=cmd()" in r for r in rows))
        at = rows.index(["Protocols"])
        got = {r[0]: r[1:3] for r in rows[at + 2:rows.index([], at)]}
        self.assertEqual(got["ARP"], ["2", "84"])
        report.save(os.path.join(self.dir, "empty.html"), engine.Engine(), "")


class Alarms(Base):
    def watcher(self, learned=True, **settings):
        self.got = []
        w = watch.Watch(self.got.append, os.path.join(self.dir, "known.json"), settings)
        if learned:
            for k in watch.KINDS:
                w.data[k]["left"] = 0
        return w

    def see(self, w, src, ts, mac=None, dst=ms.ME):
        f = ms.udp(src, 1, dst, 2, b"x")
        if mac:
            f = f[:6] + bytes.fromhex(mac.replace(":", "")) + f[12:]
        w.check(self.add(f, ts), {ms.ME})

    def test_new_device_alerts_once(self):
        w = self.watcher()
        self.see(w, "192.168.1.50", 100, "f0:18:98:00:00:01")
        self.see(w, "192.168.1.50", 200, "f0:18:98:00:00:01")
        self.assertEqual([(a.rule, a.text) for a in self.got],
                         [("New device", "f0:18:98:00:00:01 (Apple, Inc.), address 192.168.1.50")])
        self.assertIs(self.got[0].packet, self.e.packets[0])
        self.see(w, "192.168.1.51", 300, "f0:18:98:00:00:01")  # A known device with another address.
        self.assertEqual([a.rule for a in self.got], ["New device", "Unknown address"])
        w.save()
        w = self.watcher(learned=False)
        self.see(w, "192.168.1.50", 400, "f0:18:98:00:00:01")
        self.assertEqual(self.got, [])

    def test_learning(self):
        w = self.watcher(learned=False)
        for i in range(watch.LEARN + 2):
            self.see(w, "192.168.1.%d" % (50 + i % 20), 1000 + i, "f0:18:98:00:00:01")
        self.assertEqual((self.got, w.learning()), ([], 0))
        self.see(w, "192.168.1.99", 5000, "f0:18:98:00:00:01")
        self.assertEqual([a.text for a in self.got], ["192.168.1.99"])
        w.forget()
        self.assertEqual(w.learning(), watch.LEARN)

    def test_a_busy_moment_gives_two_alerts(self):
        w = self.watcher(address=False)
        for i in range(50):
            self.see(w, "192.168.1.9", 100 + i / 50, "f0:18:98:00:01:%02x" % i)
        self.see(w, "192.168.1.9", 111, "f0:18:98:00:01:00")
        self.assertEqual(len(self.got), 2)
        self.assertRegex(self.got[1].text, r"^49 new devices: .* and more$")

    def test_address_scope_and_names(self):
        w = self.watcher(device=False)
        self.see(w, WEB, 100)
        self.see(w, "192.168.1.255", 101)
        self.assertEqual(self.got, [])
        names.BOOK.table = {"192.168.1.60": "Camera"}
        self.see(w, "192.168.1.60", 102)
        self.assertEqual(self.got, [])
        w.settings["everywhere"] = True
        self.see(w, WEB, 200)
        self.assertEqual([a.text for a in self.got], [WEB + ", Google LLC, United States"])

    def test_own_card_is_not_new(self):
        w = self.watcher()
        w.check(self.add(ms.udp(ms.ME, 1, WEB, 2, b"x"), 5), {ms.ME})
        self.assertEqual(self.got, [])

    def test_new_program(self):
        w = self.watcher()
        self.e.on_program = w.program
        self.e.reset("live")
        p = self.add(ms.udp(ms.ME, 7000, WEB, 99, b"x"), 50, live=True)
        self.e.set_processes({("UDP", 7000): ("Mail", 1)})
        self.assertEqual([(a.rule, a.text) for a in self.got],
                         [("Program new to the network", "Mail, talking to 8.8.8.8 port 99")])
        self.assertIs(self.got[0].packet, p)
        self.add(ms.udp(ms.ME, 7001, WEB, 99, b"x"), 90, live=True)
        self.e.set_processes({("UDP", 7001): ("Mail", 1)})
        self.assertEqual(len(self.got), 1)

    def test_switched_off_and_damaged(self):
        w = self.watcher(device=False, address=False, program=False)
        self.see(w, "192.168.1.50", 100, "f0:18:98:00:00:01")
        self.assertEqual((self.got, w.learning(), w.data["device"]["known"]), ([], 0, {}))
        with open(w.path, "w") as f:
            json.dump({"device": 5}, f)
        self.assertTrue(self.watcher().problem)


class Calls(Base):
    PHONE = "198.51.100.60"

    def test_sample_call(self):
        self.load()
        (c,) = self.e.call_rows()
        self.assertEqual((c["from"], c["to"], c["state"]), ("Front desk (desk@example.com)", "Workshop (workshop@example.com)", "Ended"))
        self.assertAlmostEqual(c["duration"], 8.2, places=3)
        out, back = c["streams"]
        self.assertEqual([(s["dir"], s["codec"], s["expected"], s["lost"], s["late"]) for s in (out, back)],
                         [("out", "PCMU", 400, 0, 0), ("in", "PCMU", 400, 10, 0)])  # The sent stream wraps past 65535.
        self.assertLess(out["jitter_max"], 0.01)
        # The same jitter, worked out in seconds straight from the packets.
        j, last, all_j = 0.0, None, []
        for p in self.e.packets:
            if p.proto == "RTP" and p.dir == "in":
                stamp = int.from_bytes(p.data[p.pay + 4:p.pay + 8], "big") / 8000
                if last:
                    j += (abs((p.ts - last[0]) - (stamp - last[1])) - j) / 16
                    all_j.append(j * 1000)
                last = p.ts, stamp
        self.assertAlmostEqual(back["jitter_max"], max(all_j), places=6)
        self.assertAlmostEqual(back["jitter"], sum(all_j) / len(all_j), places=6)
        self.assertGreater(back["jitter"], 1)
        self.assertEqual((self.count("sip"), self.count("rtp"), self.count("call 1")), (7, 790, 797))

    def stream(self, seqs):
        p = mock.Mock(ts=0, dir="in", src="a", sport=1, dst="b", dport=2)
        s = voip.Stream(p, 1)
        for i, n in enumerate(seqs):
            s.add(i * .02, n & 0xFFFF, n * 160 & 0xFFFFFFFF, "PCMU", 8000, 200)
        r = s.row()
        return r["expected"], r["lost"], r["late"], r["packets"]

    def test_loss_counting(self):
        self.assertEqual(self.stream([1, 2, 3, 4]), (4, 0, 0, 4))
        self.assertEqual(self.stream([1, 2, 5, 6]), (6, 2, 0, 4))
        self.assertEqual(self.stream([1, 3, 2, 4]), (4, 0, 1, 4))       # Out of order.
        self.assertEqual(self.stream([1, 2, 2, 2, 4]), (4, 1, 0, 5))    # A repeat can't hide a loss.
        self.assertEqual(self.stream([5, 4, 6]), (3, 0, 1, 3))          # The first to arrive was late.
        self.assertEqual(self.stream(range(65530, 65546)), (16, 0, 0, 16))
        self.assertEqual(self.stream([1, 2, 30000, 30001, 30002]), (5, 0, 0, 5))  # The sender started again.
        self.assertEqual(self.stream([1, 2, 30000, 3, 4]), (4, 0, 0, 5))          # One stray packet.
        r, seqs = random.Random(3), list(range(60000, 75000))
        kept = [n for n in seqs if n in (60000, 74999) or r.random() > .1]
        self.assertEqual(self.stream(kept)[:2], (15000, 15000 - len(kept)))

    def message(self, first, cseq, body=b"", mine=True, call_id="x1"):
        raw = ms.sip(first, cseq, body).replace(b"sample-call-1@example.com", call_id.encode())
        return self.add(ms.udp(*((ms.ME, 5060, self.PHONE, 5060) if mine else (self.PHONE, 5060, ms.ME, 5060)), raw), 10)

    def test_call_states(self):
        def play(*answers, end=None):
            self.e.reset("file")
            self.message("INVITE sip:b@example.com SIP/2.0", "1 INVITE", ms.sdp(ms.ME, 4000))
            for a in answers:
                self.message("SIP/2.0 " + a, "1 INVITE", mine=False)
            if end:
                self.message(end + " sip:b@example.com SIP/2.0", "2 " + end)
            return self.e.call_rows()[0]["state"]

        self.assertEqual(play(), "Calling")
        self.assertEqual(play("180 Ringing"), "Ringing")
        self.assertEqual(play("401 Unauthorized", "180 Ringing", "200 OK"), "In call")
        self.assertEqual(play("200 OK", end="BYE"), "Ended")
        self.assertEqual(play("486 Busy Here"), "Busy")
        self.assertEqual(play("180 Ringing", end="CANCEL"), "Canceled")
        self.assertEqual(play("404 Not Found"), "Failed: 404 Not Found")
        self.assertEqual(play("200 OK", "488 Not Acceptable Here"), "In call")  # A refused change to a running call.

    def test_only_agreed_ports_count_as_audio(self):
        audio = ms.udp(self.PHONE, 30000, ms.ME, 4000, ms.rtp(1, 1, 1))
        self.assertEqual(self.add(audio, 9).proto, "UDP")
        self.message("INVITE sip:b@example.com SIP/2.0", "1 INVITE", ms.sdp(ms.ME, 4000))
        self.assertEqual(self.add(audio, 11).proto, "RTP")
        self.assertEqual(self.add(ms.udp(self.PHONE, 30001, ms.ME, 4001, b"\x80\xc8" + b"\0" * 20), 11).proto, "RTCP")
        self.assertEqual(self.add(ms.udp(self.PHONE, 30000, ms.ME, 4000, b"\x00\x01" + b"\0" * 20), 11).proto, "UDP")
        self.message("BYE sip:b@example.com SIP/2.0", "2 BYE")
        self.assertEqual(self.add(audio, 60).proto, "UDP")

    def test_sip_is_told_apart(self):
        for data, want in ((b"OPTIONS sip:a@b SIP/2.0\r\nCall-ID: 1\r\n\r\n", "SIP"), (b"OPTIONS * HTTP/1.1\r\n\r\n", "HTTP")):
            self.assertEqual(dissect(1, ms.tcp(ms.ME, 5000, ms.GW, 5060, 1, 1, 24, data)).proto, want)

    def test_parsing(self):
        self.assertEqual([voip.party(x) for x in ('"A \\"B\\"" <sip:a@x.y;user=phone>;tag=1', "<sip:a@x.y>", "sip:a@x.y;tag=2",
                                                  "Bob <tel:+123>", "")],
                         ['A \\"B\\" (a@x.y)', "a@x.y", "a@x.y", "Bob (+123)", ""])
        body = ("c=IN IP4 1.1.1.1\r\nm=audio 4000 RTP/AVP 8 96\r\nc=IN IP4 2.2.2.2\r\na=rtpmap:96 opus/48000/2\r\n"
                "a=rtcp:4009\r\nm=video 0 RTP/AVP 97\r\nm=audio 99999 RTP/AVP 0\r\nm=audio x RTP/AVP 0\r\n")
        self.assertEqual(voip.parse_sdp(body), [("2.2.2.2", 4000, 4009, {8: ("PCMA", 8000), 96: ("opus", 48000)})])

    def test_tree(self):
        self.load()
        for proto, label, want in (("SIP", "Call-ID", "sample-call-1@example.com"), ("RTP", "Sequence number", "65400")):
            p = next(p for p in self.e.packets if p.proto == proto)
            node = tree.for_packet(p)[-1]
            self.assertEqual((node[0], node[2], node[3]), (proto, p.pay, p.end))
            field = next(n for n in node[4] if n[0] == label)
            self.assertEqual(field[1], want)
            raw = p.data[field[2]:field[3]]
            self.assertEqual(raw if proto == "SIP" else int.from_bytes(raw, "big"),
                             b"Call-ID: sample-call-1@example.com" if proto == "SIP" else 65400)

    def test_damaged_messages_never_raise(self):
        r = random.Random(5)
        talk = [x for x in RECORDS if dissect(x[1], x[2]).proto == "SIP"]
        audio = [x for x in RECORDS if len(x[2]) == 214 and x[2][23] == 17][:20]
        for _ in range(6000):
            _, link, data, n = r.choice(talk + audio)
            b = bytearray(data[:r.choice((len(data), r.randrange(len(data) + 1)))])
            for _ in range(r.randrange(8)):
                if b:
                    b[r.randrange(len(b))] = r.randrange(256)
            self.e.ingest(1, link, bytes(b), n, False)
            tree.for_packet(self.e.packets[-1])
        self.e.call_rows()
        report.as_html(self.e, "")

    def test_calls_are_limited(self):
        with mock.patch.object(voip, "MAX_CALLS", 10):
            for i in range(30):
                self.message("INVITE sip:b@example.com SIP/2.0", "1 INVITE", ms.sdp(ms.ME, 4000 + 2 * i), call_id="c%d" % i)
        self.assertEqual(len(self.e.call_rows()), 10)
        self.assertEqual(len(self.e.voip.media), 20)


if __name__ == "__main__":
    unittest.main()
