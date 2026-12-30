"""Daily totals and the sentences of the Summary tab."""
import os
import random
import sqlite3
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import make_sample as ms  # noqa: E402
from wavelength import engine, history, insights  # noqa: E402
from wavelength.filters import compile_filter  # noqa: E402

NOON = time.mktime((2026, 3, 10, 12, 0, 0, 0, 0, -1))
DAY = 86400


class History(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "in", "history.db")
        self.h = history.History(self.path)
        self.addCleanup(lambda: self.h.close())

    def live(self):
        e = engine.Engine()
        e.on_retire = self.h.retired
        e.reset("live")
        e.local = {ms.ME}
        return e

    def add(self, day, program, site, got, sent=0, seconds=3600):
        self.h._store(history.day_of(day), [history.Use(program, site, "Ireland", got, sent, 1)], seconds)

    def test_every_byte_counts_once(self):
        """Also for connections that leave the table between two savings, and after the packets are cleared."""
        r, e, total, n = random.Random(1), self.live(), [0, 0], 0
        self.h.begin(NOON)
        with mock.patch.object(engine, "MAX_CONNS", 40):
            for step in range(3000):
                out, port, far = r.random() < .4, 5000 + r.randrange(150), "203.0.113.%d" % r.randrange(1, 9)
                a, b = ((ms.ME, port), (far, 443)) if out else ((far, 443), (ms.ME, port))
                f = ms.udp(*a, *b, bytes(r.randrange(900)))
                e.ingest(NOON + step / 10, 1, f, len(f), True)
                total[out] += len(f)
                n += 1
                if step % 70 == 0:
                    self.h.collect(e, NOON + step / 10)
                if step == 1500:
                    self.h.collect(e, NOON + 150, True)
                    before = [sum(getattr(u, k) for u in history.of_capture(e).uses) for k in ("got", "sent")]
                    self.assertEqual(before, total)
                    e.reset("live")
        self.h.end(e, NOON + 300)
        p = self.h.read(1, NOON + 300)
        self.assertEqual([sum(u.got for u in p.uses), sum(u.sent for u in p.uses)], total)
        self.assertAlmostEqual(p.seconds, 300, delta=1)

    def test_program_found_late(self):
        e = self.live()
        self.h.begin(NOON)
        f = ms.udp(ms.ME, 5000, "203.0.113.1", 443, b"x" * 100)
        e.ingest(NOON, 1, f, len(f), True)
        self.h.collect(e, NOON + 1)
        self.assertEqual(self.h.read(1, NOON).uses, [])
        e.set_processes({("UDP", 5000): ("Mail", 1)})
        self.h.collect(e, NOON + 2)
        self.assertEqual([u.program for u in self.h.read(1, NOON).uses], ["Mail"])

    def test_what_is_left_out(self):
        e = self.live()
        for a, b in (("10.0.0.1", "10.0.0.2"), ("203.0.113.1", "203.0.113.2")):  # Between other computers.
            f = ms.udp(a, 1, b, 2, b"x")
            e.ingest(NOON, 1, f, len(f), True)
        self.h.begin(NOON)
        self.h.end(e, NOON + 9)
        self.assertEqual(self.h.read(1, NOON).uses, [])
        self.h.settings["on"] = False
        f = ms.udp(ms.ME, 1, "203.0.113.2", 2, b"x")
        e.ingest(NOON, 1, f, len(f), True)
        self.h.begin(NOON)
        self.h.end(e, NOON + 9)
        self.assertEqual(self.h.read(1, NOON).uses, [])

    def test_days(self):
        for n, size in ((120, 9), (9, 10), (6, 20), (0, 40)):
            self.add(NOON - n * DAY, "P%d" % n, "a.com", size)
        self.assertEqual([sum(u.got for u in self.h.read(d, NOON).uses) for d in (1, 7, 30)], [40, 60, 70])
        week = self.h.read(7, NOON)
        self.assertEqual((len(week.days), week.days[-1][:2], week.new), (7, (history.day_of(NOON), 40), ["P0", "P6"]))
        self.assertEqual(self.h._open().execute("SELECT COUNT(*) FROM days").fetchone()[0], 3)  # The oldest is deleted.
        self.assertIsNone(self.h.read(30, NOON).new)  # There is nothing to compare with.
        self.assertEqual(history.back("2026-03-01", 1), "2026-02-28")

    def test_too_many_sites(self):
        with mock.patch.object(history, "MOST_ROWS", 20):
            for i in range(50):
                self.add(NOON, "P", "s%d.com" % i, 1)
        uses = self.h.read(1, NOON).uses
        self.assertEqual((sum(u.got for u in uses), any(u.site == history.OTHER for u in uses), len(uses) < 23), (50, True, True))

    def test_file(self):
        self.add(NOON, "Secret", "a.com", 1)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.h.forget()
        self.assertEqual(self.h.read(30, NOON).uses, [])
        with open(self.path, "rb") as f:
            self.assertNotIn(b"Secret", f.read())
        self.h.close()
        with open(self.path, "wb") as f:
            f.write(b"not a database at all" * 100)
        self.assertEqual(self.h.read(1, NOON).uses, [])
        self.assertIn("damaged", self.h.problem)
        self.assertTrue(os.path.exists(self.path + ".damaged"))
        self.h.close()
        bad = history.History("/dev/null/x/history.db", {"on": "yes", "days": -4, "z": 1})
        self.assertEqual(bad.settings, {"on": True, "days": 1})
        bad.begin(NOON)
        bad.collect(self.live(), NOON)
        self.assertIn("stopped", bad.problem)
        self.assertRaises((OSError, sqlite3.Error), bad.read, 1, NOON)

    def test_names(self):
        for host, want in (("www.google.com", "google.com"), ("a.b.bbc.co.uk.", "bbc.co.uk"), ("t.co", "t.co"), ("x.y.io", "y.io"),
                           ("", "Google LLC"), ("8.8.8.8", "Google LLC")):
            self.assertEqual(history.site_of(host, "8.8.8.8"), want)
        self.assertEqual(history.site_of("printer.example.com", "192.168.1.9"), history.LOCAL)
        for process, want in (("Google Chrome Helper", "Google Chrome"), ("Google Chrome He", "Google Chrome"), ("Slack Helper (Renderer)", "Slack"),
                              ("com.apple.WebKit.Networking", "Safari and web views"), ("curl", "curl"), ("Home Helper Pro", "Home Helper Pro")):
            self.assertEqual(history.program_of(process), want)


class Sentences(unittest.TestCase):
    def period(self, uses, **more):
        return history.Period(uses, more.pop("seconds", 7200), [], more.pop("new", None), more.pop("usual", None), more.pop("plain", []))

    def test_sentences(self):
        U = history.Use
        p = self.period([U("Safari and web views", "a.com", "Ireland", 60_000_000, 1_000_000, 5), U("cloudd", "Apple Inc.", "France", 1_000_000, 38_000_000, 2)],
                        new=["curl"], usual=1_000_000, plain=[("curl", "b.com")])
        text = [f.text for f in insights.findings(p, True)]
        self.assertEqual(insights.headline(p, "Today"), "Today, your Mac received 61.0 MB and sent 39.0 MB.")
        self.assertEqual(text, [
            "Safari and web views used the most data: 61.0 MB, 61% of the total.",
            "The busiest website or service was a.com, with 61.0 MB, used by Safari and web views.",
            "cloudd (iCloud) mostly sends: 38.0 MB sent, 1.0 MB received. That is normal for backups, uploads and video calls.",
            "1 program used the network for the first time: curl.",
            "That is more than usual: 50.0 MB per hour, compared with about 1.0 MB.",
            "The data went to and from 2 countries, most of it Ireland and France.",
            "Not encrypted, so others on the way could read it: traffic with b.com."])
        for f in insights.findings(p, True):
            if f.filter:
                compile_filter(f.filter)
        self.assertEqual(insights.findings(self.period([])), [])
        self.assertIn("could not be found", insights.findings(self.period([U("", "x", "", 50, 0, 1), U("a", "x", "", 50, 0, 1)]))[-1].text)

    def test_filters_and_words(self):
        for group, key, want in (("site", "a.com", 'host "a.com"'), ("site", "Amazon.com, Inc.", 'owner "Amazon.com, Inc."'), ("site", "203.0.113.1", "ip 203.0.113.1"),
                                 ("site", "2001:db8::1", "ip 2001:db8::1"), ("site", history.LOCAL, ""), ("program", "", ""), ("program", 'a"b', 'process "a\\"b"')):
            self.assertEqual(insights.filter_for(group, key), want)
            compile_filter(want)
        self.assertEqual([insights.duration(s) for s in (1, 45, 60, 3600, 3725)], ["1 second", "45 seconds", "1 min", "1 h", "1 h 2 min"])
        self.assertEqual(insights.listed("abcde"), "a, b, c and 2 more")


if __name__ == "__main__":
    unittest.main()
