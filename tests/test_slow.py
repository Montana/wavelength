"""Tests for the "Why is it slow?" check, without using the internet."""
import os
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wavelength import engine, slow  # noqa: E402

PING = "\n".join("64 bytes from 192.0.2.1: icmp_seq=%d ttl=64 time=%s ms" % (i, t) for i, t in enumerate(("2.0", "3.0", "4.0"))) + \
    "\n3 packets transmitted, 3 packets received, %s%% packet loss\n"
OK = b"HTTP/1.1 200 OK\r\n\r\n<TITLE>Success</TITLE>"


def answered(connect=.02, wait=.05, failed=(), reply=OK):
    return {"connect": connect, "wait": wait, "failed": list(failed), "reply": reply, "tls": 0}


def well():
    """Every step works."""
    return {"wifi": slow.wifi_check(-50, -90, 800, "5 GHz"), "router": slow.router_check(PING % "0.0"), "internet": slow.internet_check([.02], OK),
            "dns": slow.dns_check(["192.0.2.1"], [.01]), "site": slow.site_check("a.example", [answered()])}


class Server:
    """Answers HTTP requests on this Mac after a delay."""

    def __init__(self, delay=0, reply=OK):
        self.sock, self.delay, self.reply, self.asked = socket.create_server(("127.0.0.1", 0)), delay, reply, []
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.asked.append(c.recv(4096))
            time.sleep(self.delay)
            c.sendall(self.reply)
            c.close()


class Measuring(unittest.TestCase):
    def test_sites(self):
        for text, want in (("example.com", ("example.com", 443, True, "/")), (" http://a.example:8080/x?q=1#f ", ("a.example", 8080, False, "/x")),
                           ("https://user:pw@a.example./", ("a.example", 443, True, "/")), ("bücher.example", ("xn--bcher-kva.example", 443, True, "/")),
                           ("https://[2001:db8::1]/", ("2001:db8::1", 443, True, "/")), ("a.example/a b\r\nX: y", ("a.example", 443, True, "/a%20bX:%20y"))):
            self.assertEqual(slow.parse_site(text), want)
        for text in ("", "   ", "two words", "ftp://a.example", "https://", "a.example:99999", "-o\"x", "a..example", "https://[::1"):
            with self.assertRaises(slow.BadSite, msg=text):
                slow.parse_site(text)

    def test_wifi(self):
        self.assertEqual([slow.wifi_check(*x, 100, "2.4 GHz").status for x in ((-55, -90), (-72, -95), (-85, -95), (-60, -70))],
                         ["Good", "Slow", "Problem", "Problem"])
        self.assertIn("800 Mbit/s on 5 GHz", well()["wifi"].text)
        now = ("en0", -55, -90, 800.0, "5 GHz")
        for found, iface, want in ((None, "en0", False), (now, "en0", True), (now, "en7", False), (now, "utun3", True)):
            with mock.patch.object(slow.macos, "wifi", return_value=found):
                self.assertEqual(bool(slow.wifi(iface)), want)
        real = slow.macos.wifi()  # Must not crash, with or without Wi-Fi.
        self.assertTrue(real is None or len(real) == 5 and real[1] < 0)

    def test_router(self):
        self.assertEqual((slow.router_check(PING % "0.0").status, slow.router_check(PING % "10.0").status, slow.router_check(PING % "40.0").status,
                          slow.router_check("").status), ("Good", "Slow", "Problem", "Not known"))
        self.assertAlmostEqual(slow.router_check(PING % "0.0").facts["time"], .003)

    def test_site(self):
        s = Server(.7)
        self.addCleanup(s.sock.close)
        c = slow.site("127.0.0.1", s.port, False, "/x")
        self.assertEqual((c.status, len(s.asked)), ("Slow", 3))
        self.assertIn(b"GET /x HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % s.port, s.asked[0])
        self.assertNotIn(b"Cookie", s.asked[0])
        quick = Server(reply=b"HTTP/1.1 503 Busy\r\n\r\n")
        self.addCleanup(quick.sock.close)
        self.assertTrue(slow.site("127.0.0.1", quick.port, False, "/").facts["error"])
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))  # Nobody listens.
            self.assertTrue(slow.site("127.0.0.1", closed.getsockname()[1], False, "/").facts["down"])

    def test_dns(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            seen = []

            def serve():
                data, who = s.recvfrom(512)
                seen.append(data)
                s.sendto(struct.pack(">H", struct.unpack(">H", data[:2])[0] ^ 1) + data[2:], who)  # Not the answer to this question.
                time.sleep(.1)
                s.sendto(data, who)
            threading.Thread(target=serve, daemon=True).start()
            t = slow.ask_dns("127.0.0.1", "www.a.example", port=s.getsockname()[1])
            self.assertTrue(.09 < t < 1.5, t)
            self.assertIn(b"\3www\1a\7example\0\0\1\0\1", seen[0])
            self.assertIsNone(slow.ask_dns("127.0.0.1", "a.example", .1, s.getsockname()[1]))
        self.assertIsNone(slow.dns("192.0.2.1"))
        text = "resolver #1\n  nameserver[0] : 192.0.2.1\n  nameserver[1] : fe80::1%en0\nresolver #2\n  nameserver[0] : 192.0.2.9\n"
        with mock.patch.object(slow, "run", return_value=text):
            self.assertEqual(slow.dns_servers(), ["192.0.2.1", "fe80::1%en0"])

    def test_busy(self):
        e = engine.Engine()
        self.assertEqual(slow.usage(e), {})
        c = slow.busy({1: ("Backup", 0, 1000), 2: ("Mail", 5, 5)}, {1: ("Backup", 100, 4_001_000), 2: ("Mail", 50, 9), 3: ("Mail", 10, 0)}, 2)
        self.assertEqual((c.status, c.facts), ("Slow", {"name": "Backup", "sends": True}))
        self.assertEqual(slow.busy({}, {1: ("Mail", 100, 0)}, 2).status, "Good")


class Answers(unittest.TestCase):
    def say(self, **changes):
        return [what for what, _ in slow.explain([c for c in {**well(), **changes}.values() if c], "a.example")]

    def test_each_cause_is_named(self):
        far = slow.router_check(PING % "40.0")
        late = slow.internet_check([.5], OK)
        upload = slow.busy({}, {1: ("Backup", 0, 9_000_000)}, 3)
        self.assertEqual(self.say(), [])
        self.assertEqual(self.say(busy=upload), [])  # A busy program is no problem while everything answers quickly.
        for want, changes in (
                ("Your Wi-Fi signal is very weak.", {"wifi": slow.wifi_check(-88, -92, 6, ""), "router": far}),
                ("The delay is between your Mac and your router.", {"router": far, "internet": late}),
                ("Backup is using much of your connection.", {"router": far, "busy": upload}),
                ("The delay is in your internet connection, after your router.", {"internet": late}),
                ("Your router works, but the internet behind it can't be reached.", {"internet": slow.internet_check([], b""), "site": slow.Check(
                    "site", slow.BAD, "", {"down": True}), "dns": slow.dns_check(["192.0.2.1"], [None])}),
                ("This network wants you to sign in first.", {"internet": slow.internet_check([.01], b"HTTP/1.1 302 Found\r\n\r\n")}),
                ("Looking up website names is slow.", {"dns": slow.dns_check(["192.0.2.1"], [.8])}),
                ("Looking up website names doesn't work properly.", {"dns": slow.dns_check(["192.0.2.1", "192.0.2.2"], [None, .01])}),
                ("a.example doesn't seem to exist.", {"site": slow.Check("site", slow.BAD, "", {"missing": True})}),
                ("The problem is at a.example, not on your side.", {"site": slow.Check("site", slow.BAD, "", {"down": True})}),
                ("a.example itself is slow to answer.", {"site": slow.site_check("a.example", [answered(wait=2)])}),
                ("a.example is slow to reach, though the rest of the internet isn't.", {"site": slow.site_check("a.example", [answered(.4, .4)])}),
                ("a.example doesn't answer over IPv6, so each visit can start with a wait.", {
                    "site": slow.site_check("a.example", [answered(failed=[socket.AF_INET6])])}),
                ("Your connection is slow for its size: 2.0 Mbit/s down, 1.0 Mbit/s up.", {"speed": slow.speed_check(2e6, 1e6)})):
            self.assertEqual(self.say(**changes)[0], want)

    def test_missing_answers_are_not_problems(self):
        self.assertEqual(self.say(wifi=None, dns=None, router=slow.router_check(""), speed=slow.Check("speed", slow.UNKNOWN, "")), [])
        with mock.patch.object(slow, "route", return_value=("", "")):
            got = slow.check(("a.example", 443, True, "/"))
        self.assertEqual(slow.explain(got, "a.example")[0][0], "The internet can't be reached.")


if __name__ == "__main__":
    unittest.main()
