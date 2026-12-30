"""Tests for sending packets. Nothing leaves this Mac."""
import os
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import make_sample as ms  # noqa: E402
from wavelength import capfile, send, tree  # noqa: E402

FAR = "203.0.113.9"


def wrong(link, data):
    """Fields that the packet tree marks as wrong."""
    def walk(nodes):
        for label, value, _, _, kids in nodes:
            if "checksum" in label.lower() and "wrong" in str(value).lower():
                yield label
            yield from walk(kids)
    return list(walk(tree.build(link, data)))


class Sending(unittest.TestCase):
    def test_hex(self):
        self.assertEqual(send.parse_hex("01 0a:FF\n10\t11"), b"\x01\x0a\xff\x10\x11")
        self.assertEqual(send.parse_hex(send.as_hex(bytes(range(40)))), bytes(range(40)))
        for text in ("", "  ", "1", "0g", "01 2", "0x01", "٠١"):
            with self.assertRaises(send.SendError, msg=text):
                send.parse_hex(text)

    def test_good_packets_stay_the_same(self):
        with open(os.path.join(ROOT, "samples", "sample.pcap"), "rb") as f:
            for ts, link, data, n in capfile.read_packets(f):
                if len(data) == n and not wrong(link, data):
                    self.assertEqual(send.repair(link, data), data, send.describe(link, data))

    def test_repair(self):
        for make in (lambda x: ms.udp(ms.ME, 5000, FAR, 9999, x), lambda x: ms.tcp(ms.ME, 5000, FAR, 9999, 1, 1, 24, x)):
            good = make(b"some contents that are long enough")
            for changed in (good[:-6] + b"abc" + b"and more", good[:-10]):
                self.assertEqual(bool(wrong(1, changed)), len(changed) > len(good))  # A packet that is cut short can't be judged.
                fixed = send.repair(1, changed)
                self.assertEqual((wrong(1, fixed), len(fixed)), ([], len(changed)))
                self.assertEqual((fixed[54:], struct.unpack(">H", fixed[16:18])[0]), (changed[54:], len(changed) - 14))
        short = ms.udp(ms.ME, 5000, FAR, 9999, b"hi")
        self.assertEqual(send.repair(1, short + bytes(60 - len(short))), short + bytes(60 - len(short)))  # Padding stays padding.
        for link, data in ((1, b"\1"), (1, bytes(14)), (12, b"\x45"), (0, b""), (147, b"abc"), (1, short[:20])):
            try:
                send.repair(link, data)
            except send.SendError:
                pass

    def test_sending(self):
        got, frames = [], []
        rd, wr = os.pipe()
        self.addCleanup(os.close, rd)
        sock = mock.Mock(fileno=lambda: wr)
        with mock.patch.object(send.supersocket, "L2bpfSocket", lambda **k: sock), mock.patch.object(send.fcntl, "ioctl", lambda *a: struct.pack("I", 1)):
            begin = time.monotonic()
            self.assertEqual(send.send("en0", 1, b"abc", 5, 0, sent=got.append), 5)  # 0 ms becomes the shortest allowed pause.
            self.assertGreaterEqual(time.monotonic() - begin, .04)
            frames.append(os.read(rd, 99))
            self.assertEqual((got, frames), ([1, 2, 3, 4, 5], [b"abc" * 5]))
            stop = threading.Event()
            threading.Timer(.1, stop.set).start()
            self.assertEqual(send.send("en0", 1, b"x", 9999, 60_000, stop.is_set), 1)
            with self.assertRaisesRegex(send.SendError, "another kind of network"):
                send.send("en0", 0, b"abc")
            os.close(wr)
            with self.assertRaisesRegex(send.SendError, "Packet 1 was not sent"):
                send.send("en0", 1, b"abc")
        self.assertEqual(sock.close.call_count, 4)
        with self.assertRaisesRegex(send.SendError, "Could not open"):
            send.send("nope9", 1, b"abc")

    def test_asking_the_router(self):
        ask = bytes.fromhex("ffffffffffff 020000000020 0806 0001 0800 0604 0001 020000000020 c0a80114 000000000000 c0a80101")
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(a.close)
        self.addCleanup(b.close)

        def answer(ip):
            f = bytes.fromhex("020000000020 020000000001 0806 0001 0800 0604 0002 020000000001") + ip + bytes(10)
            return struct.pack("<IIIIH", 1, 0, len(f), len(f), 18) + f
        with mock.patch.object(send, "open_device", lambda i: mock.Mock(fileno=lambda: a.fileno(), get_blen=lambda: 4096)):
            b.send(answer(bytes((192, 168, 1, 9))))  # Somebody else.
            b.send(answer(bytes((192, 168, 1, 1))))
            self.assertEqual(send.hardware_address("en0", ask), "02:00:00:00:00:01")
            self.assertEqual(b.recv(99), ask)
            with self.assertRaisesRegex(send.SendError, "did not say"):
                send.hardware_address("en0", ask, .05)

    def test_templates_without_a_router(self):
        with mock.patch.object(send.subprocess, "run", side_effect=OSError):
            for n in range(len(send.TEMPLATES)):
                with self.assertRaisesRegex(send.SendError, "No router"):
                    send.template(n, "en0")


if __name__ == "__main__":
    unittest.main()
